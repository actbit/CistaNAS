using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto.V8;
using DokanNet;
using DokanFileAccess = DokanNet.FileAccess;

namespace CistaNAS.Client;

/// <summary>Read-only Dokan callbacks for one independently owner-verified V8 namespace.
/// No ordinary or V7 fallback, no client file cache, no write/delete/flush publication.</summary>
internal sealed class V8DokanReadOnlyFileSystem : IDokanOperations, IDisposable
{
    private const int MaxEntries = V8NamespaceProjection.MaxEntries;
    private const int MaxOpenFiles = 16;
    private static readonly DateTime Stamp = DateTime.UnixEpoch;
    private static readonly char[] InvalidWindowsName = ['<', '>', ':', '"', '|', '?', '*', '\\', '/'];
    private volatile ComputerView _view;
    private readonly CancellationTokenSource _session;
    private readonly CancellationTokenRegistration _logout;
    private readonly byte[] _group;
    private readonly Func<Entry, CancellationToken, Task<V8PinnedFileReader>> _open;
    private readonly ConcurrentDictionary<Handle, byte> _handles = new();
    private readonly object _state = new();
    private int _closed;
    private string? _writablePath;
    private Func<CancellationToken, Task<ComputerView>>? _refresh;
    private Func<Entry, CancellationToken, Task<V8FuseWriteCoordinator>>? _openWriter;
    private Func<Entry, CancellationToken, Task<V8FuseKnownLengthWriteSession>>? _openSequential;
    private bool _refreshRequired;

    private sealed record Entry(string Path, V8VerifiedNamespaceEntry? Signed, long Length);
    private sealed record ComputerView(Dictionary<string, Entry> Paths, Dictionary<string, Entry[]> Children);
    private sealed class Handle(Entry entry, bool wantsRead, FileShare share, bool wantsWrite = false) : IDisposable
    {
        internal Entry Entry { get; } = entry;
        internal bool WantsRead { get; } = wantsRead;
        internal FileShare Share { get; } = share;
        internal bool WantsWrite { get; } = wantsWrite;
        internal readonly object Io = new();
        internal V8FuseWriteCoordinator? Writer { get; set; }
        internal V8FuseKnownLengthWriteSession? Sequential { get; set; }
        internal V8PinnedFileReader? Reader { get; set; }
        public void Dispose()
        {
            // Cancel an unsealed sequential stream before waiting on the
            // callback lock, so a write blocked by backpressure can unwind.
            // A sealed explicit flush still owns its outcome.
            if (Sequential is { } sequential) sequential.DisposeAsync().AsTask().GetAwaiter().GetResult();
            lock (Io)
            {
                Reader?.Dispose();
                // Discard, including on Cleanup. Only FlushFileBuffers may publish.
                if (Writer is { } writer) writer.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
        }
    }

    private V8DokanReadOnlyFileSystem(ComputerView view, byte[] group, CancellationTokenSource session,
        Func<Entry, CancellationToken, Task<V8PinnedFileReader>> open)
    {
        _view = view;
        _group = group;
        _session = session;
        _open = open;
        _logout = session.Token.Register(ReleaseReaders);
    }

    internal static async Task<V8DokanReadOnlyFileSystem> OpenAsync(CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard independentlyPinnedCard,
        ReadOnlyMemory<byte> volumePassword, CancellationToken loginLifetime, CancellationToken ct = default)
    {
        if (!loginLifetime.CanBeCanceled || volumePassword.IsEmpty)
            throw new ArgumentException("A live V8 owner login and explicit unlock are required.");
        var session = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime);
        byte[] group = [];
        try
        {
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(ct, session.Token);
            using var unlocked = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword.Span);
            group = unlocked.Borrow().ToArray();
            var view = await LoadViewAsync(client, owner, volume, independentlyPinnedCard, group, session.Token, attempt.Token);
            attempt.Token.ThrowIfCancellationRequested();
            return new(view, group, session, (entry, token) =>
            {
                var signed = entry.Signed!;
                return client.OpenVerifiedOwnerPinnedFileAsync(owner, signed.FileScope!, signed.VerifiedMetadata!,
                    group, session.Token, token);
            });
        }
        catch
        {
            CryptographicOperations.ZeroMemory(group);
            session.Dispose();
            throw;
        }
    }

    private static async Task<ComputerView> LoadViewAsync(CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession owner, V8OwnOwnerVolume volume, V8ContactIdentityCard independentlyPinnedCard,
        byte[] group, CancellationToken session, CancellationToken ct)
    {
        var names = await client.ListVerifiedOwnerNamespaceAsync(owner, independentlyPinnedCard,
            volume.Scope.VolumeId, volume.Scope.KeyEpoch, group, session, ct: ct)
            ?? throw new NotSupportedException("The verified V8 owner namespace is unavailable.");
        if (names.Entries.Count > MaxEntries)
            throw new NotSupportedException("The V8 read-only name projection exceeds its bounded size.");
        var all = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase) { [""] = new("", null, 0) };
        foreach (var signed in names.Entries)
        {
            string path = Normalize(signed.RelativePath);
            if (path.Length == 0 || all.ContainsKey(path))
                throw new InvalidDataException("The verified namespace has a Windows name collision.");
            long length = 0;
            if (signed.FileScope is { } expected)
            {
                using var pinned = await client.OpenVerifiedOwnerPinnedFileAsync(owner, expected,
                    signed.VerifiedMetadata ?? throw new InvalidDataException("No signed file metadata."),
                    group, session, ct);
                length = pinned.Length;
            }
            all.Add(path, new(path, signed, length));
        }
        var lists = new Dictionary<string, Entry[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var parent in all.Values.Where(e => e.Signed?.FileScope is null))
            lists.Add(parent.Path, all.Values.Where(e => e.Path.Length != 0 && Parent(e.Path) == parent.Path)
                .OrderBy(e => e.Path, StringComparer.OrdinalIgnoreCase).ToArray());
        if (lists.Values.Sum(children => children.Length) != all.Count - 1)
            throw new InvalidDataException("The verified namespace has no Windows-compatible parent.");
        return new(all, lists);
    }

    internal static async Task<V8DokanReadOnlyFileSystem> OpenPrivateWriteFixtureAsync(
        CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner, V8OwnOwnerVolume volume,
        V8ContactIdentityCard independentlyPinnedCard, ReadOnlyMemory<byte> volumePassword,
        string exactExistingPath, Func<CancellationToken, ValueTask<byte[]>> readVolumePassphrase,
        Func<CancellationToken, ValueTask<byte[]>> readCommunicationPassphrase,
        CancellationToken loginLifetime, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(readVolumePassphrase);
        ArgumentNullException.ThrowIfNull(readCommunicationPassphrase);
        if (!await client.IsSignedOwnerFileSaveAvailableAsync(owner, ct))
            throw new NotSupportedException("The verified V8 owner write capability is unavailable.");
        var adapter = await OpenAsync(client, owner, volume, independentlyPinnedCard, volumePassword, loginLifetime, ct);
        try
        {
            if (!adapter._view.Paths.TryGetValue(Normalize(exactExistingPath), out var target)
                || target.Signed?.FileScope is null || target.Length > V8FuseOwnerWriteBinding.MaxPlaintextBytes)
                throw new NotSupportedException("An exact existing bounded V8 file is required.");
            adapter._writablePath = target.Path;
            adapter._refresh = token => LoadViewAsync(client, owner, volume, independentlyPinnedCard,
                adapter._group, adapter._session.Token, token);
            adapter._openWriter = async (entry, token) =>
            {
                using var baseline = await adapter._open(entry, token);
                return await V8FuseOwnerWriteBinding.OpenIsolatedAsync(true, client, owner, volume,
                    entry.Signed!.FileScope!, baseline, readVolumePassphrase, adapter._session.Token, token,
                    readOwnedCommunicationPassphrase: readCommunicationPassphrase);
            };
            return adapter;
        }
        catch { adapter.Dispose(); throw; }
    }

    /// <summary>Managed-callback-only opt-in for the existing exact private
    /// named sequential writer. Does not mount a Dokan driver or advertise
    /// ordinary writable mount capability.</summary>
    internal static async Task<V8DokanReadOnlyFileSystem> OpenPrivateSequentialWriteFixtureAsync(
        CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner, V8OwnOwnerVolume volume,
        V8ContactIdentityCard independentlyPinnedCard, ReadOnlyMemory<byte> volumePassword,
        Func<CancellationToken, ValueTask<byte[]>> readCommunicationPassphrase,
        CancellationToken loginLifetime, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(readCommunicationPassphrase);
        var capability = await client.ReadPrivateNamedSequentialWriteCapabilityAsync(owner, volume.Scope.VolumeId, ct)
            ?? throw new NotSupportedException("The private named sequential writer is unavailable.");
        var target = capability.Target;
        var adapter = await OpenAsync(client, owner, volume, independentlyPinnedCard, volumePassword, loginLifetime, ct);
        try
        {
            var entry = adapter._view.Paths.Values.SingleOrDefault(e => e.Signed?.FileScope?.File == target.File);
            if (entry?.Signed?.FileScope is not { } prior || prior.ContentGeneration != target.ContentGeneration - 1)
                throw new InvalidDataException("The sequential capability is not the next independently verified mounted file generation.");
            adapter._writablePath = entry.Path;
            adapter._refresh = token => LoadViewAsync(client, owner, volume, independentlyPinnedCard,
                adapter._group, adapter._session.Token, token);
            adapter._openSequential = async (candidate, token) =>
            {
                using var baseline = await adapter._open(candidate, token);
                if (baseline.Scope != prior || baseline.Scope.File != target.File)
                    throw new InvalidDataException("The private sequential predecessor has changed.");
                Guid operation = Guid.NewGuid();
                return new V8FuseKnownLengthWriteSession(target, async (body, length, stop) =>
                {
                    byte[] communication = await readCommunicationPassphrase(stop);
                    try
                    {
                        return await client.ReplacePrivateSequentialOwnerFileAsync(owner, target, operation,
                            length, body, adapter._group, communication, adapter._session.Token, stop);
                    }
                    finally { CryptographicOperations.ZeroMemory(communication); }
                }, adapter._session.Token, capability.MaxPlainLength);
            };
            return adapter;
        }
        catch { adapter.Dispose(); throw; }
    }

    public NtStatus CreateFile(string fileName, DokanFileAccess access, FileShare share,
        FileMode mode, FileOptions options, FileAttributes attributes, IDokanFileInfo info)
    {
        const DokanFileAccess readBits = DokanFileAccess.ReadData | DokanFileAccess.ReadAttributes
            | DokanFileAccess.ReadExtendedAttributes | DokanFileAccess.ReadPermissions | DokanFileAccess.GenericRead
            | DokanFileAccess.Synchronize;
        const DokanFileAccess writeBits = DokanFileAccess.WriteData | DokanFileAccess.GenericWrite;
        bool wantsWrite = (access & writeBits) != 0;
        if (mode != FileMode.Open || (access & ~(readBits | writeBits)) != 0
            || (wantsWrite && ((_openWriter is null && _openSequential is null)
                || share != FileShare.None || options != FileOptions.None
                || _openSequential is not null && (access & (DokanFileAccess.ReadData | DokanFileAccess.GenericRead)) != 0))
            || info.DeletePending
            || (options & FileOptions.DeleteOnClose) != 0)
            return DokanResult.AccessDenied;
        return Run(() =>
        {
            if (!_view.Paths.TryGetValue(Normalize(fileName), out var node)) return DokanResult.FileNotFound;
            if (wantsWrite && !IsWritable(node)) return DokanResult.AccessDenied;
            bool directory = node.Signed?.FileScope is null;
            if (!directory && info.IsDirectory) return DokanResult.NotADirectory;
            bool wantsRead = !directory && (access & (DokanFileAccess.ReadData | DokanFileAccess.GenericRead)) != 0;
            var handle = new Handle(node, wantsRead, share, wantsWrite);
            lock (_state)
            {
                _session.Token.ThrowIfCancellationRequested();
                if (!_view.Paths.TryGetValue(node.Path, out var latest) || !ReferenceEquals(latest, node)
                    || _refreshRequired && IsWritable(node)) return DokanResult.AccessDenied;
                if (_handles.Count >= MaxOpenFiles || info.Context is not null
                    || _handles.Keys.Any(prior => string.Equals(prior.Entry.Path, node.Path, StringComparison.OrdinalIgnoreCase)
                        && (wantsWrite || prior.WantsWrite || wantsRead && (prior.Share & FileShare.Read) == 0
                            || prior.WantsRead && (share & FileShare.Read) == 0)))
                    return DokanResult.SharingViolation;
                _handles.TryAdd(handle, 0);
            }
            V8PinnedFileReader? reader = null;
            V8FuseWriteCoordinator? writer = null;
            V8FuseKnownLengthWriteSession? sequential = null;
            try
            {
                if (wantsWrite && _openSequential is not null) sequential = _openSequential(node, _session.Token).GetAwaiter().GetResult();
                else if (wantsWrite) writer = _openWriter!(node, _session.Token).GetAwaiter().GetResult();
                else if (wantsRead) reader = _open(node, _session.Token).GetAwaiter().GetResult();
                lock (_state)
                {
                    _session.Token.ThrowIfCancellationRequested();
                    handle.Writer = writer;
                    writer = null;
                    handle.Sequential = sequential;
                    sequential = null;
                    handle.Reader = reader;
                    reader = null;
                    info.IsDirectory = directory;
                    info.Context = handle;
                }
                return DokanResult.Success;
            }
            catch
            {
                _handles.TryRemove(handle, out _);
                throw;
            }
            finally
            {
                reader?.Dispose();
                if (writer is not null) writer.DisposeAsync().AsTask().GetAwaiter().GetResult();
                if (sequential is not null) sequential.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
        });
    }

    public NtStatus ReadFile(string fileName, byte[] buffer, out int bytesRead, long offset, IDokanFileInfo info)
    {
        int count = 0;
        var status = Run(() =>
        {
            if (offset < 0 || info.Context is not Handle h || !_handles.ContainsKey(h))
                return DokanResult.InvalidHandle;
            if (h.Writer is not null && h.WantsRead)
            {
                lock (h.Io)
                {
                    if (!_handles.ContainsKey(h)) return DokanResult.InvalidHandle;
                    count = h.Writer.ReadAsync(buffer, offset, _session.Token).GetAwaiter().GetResult();
                    _session.Token.ThrowIfCancellationRequested();
                    return DokanResult.Success;
                }
            }
            if (h.Reader is not { } reader) return DokanResult.InvalidHandle;
            while (count < buffer.Length && offset < reader.Length)
            {
                int ask = Math.Min(V8PinnedFileReader.MaxReadBytes, buffer.Length - count);
                int got = reader.ReadAsync(offset, buffer.AsMemory(count, ask), _session.Token).AsTask().GetAwaiter().GetResult();
                if (got == 0) break;
                count += got;
                offset += got;
            }
            _session.Token.ThrowIfCancellationRequested();
            return DokanResult.Success;
        });
        if (status != DokanResult.Success)
        {
            CryptographicOperations.ZeroMemory(buffer);
            count = 0;
        }
        bytesRead = count;
        return status;
    }

    public NtStatus GetFileInformation(string fileName, out FileInformation fileInfo, IDokanFileInfo info)
    {
        FileInformation result = default;
        var status = Run(() =>
        {
            if (!_view.Paths.TryGetValue(Normalize(fileName), out var entry)) return DokanResult.FileNotFound;
            lock (_state)
                if (_refreshRequired && IsWritable(entry)) return DokanResult.AccessDenied;
            result = Info(entry);
            return DokanResult.Success;
        });
        fileInfo = result;
        return status;
    }

    public NtStatus FindFiles(string fileName, out IList<FileInformation> files, IDokanFileInfo info)
    {
        IList<FileInformation> result = Array.Empty<FileInformation>();
        var status = Run(() =>
        {
            if (!_view.Children.TryGetValue(Normalize(fileName), out var entries)) return DokanResult.PathNotFound;
            lock (_state)
                if (_refreshRequired && entries.Any(IsWritable)) return DokanResult.AccessDenied;
            result = entries.Select(Info).ToArray();
            return DokanResult.Success;
        });
        files = result;
        return status;
    }

    public NtStatus FindFilesWithPattern(string fileName, string searchPattern,
        out IList<FileInformation> files, IDokanFileInfo info)
    { files = []; return DokanResult.NotImplemented; }

    public void Cleanup(string fileName, IDokanFileInfo info) => CloseFile(fileName, info);
    public void CloseFile(string fileName, IDokanFileInfo info)
    {
        if (info.Context is Handle handle)
        {
            if (handle.Sequential is not null)
            {
                // Detach first; cancellation of backpressure must not wait for
                // the writer's callback lock. The session's own close order
                // decides whether an already sealed flush completes.
                bool detached;
                lock (_state) detached = _handles.TryRemove(handle, out _);
                if (detached) handle.Dispose();
                info.Context = null;
                return;
            }
            lock (handle.Io)
            {
                bool removed;
                lock (_state) removed = _handles.TryRemove(handle, out _);
                if (removed) handle.Dispose();
            }
        }
        info.Context = null;
    }
    public NtStatus WriteFile(string fileName, byte[] buffer, out int bytesWritten, long offset, IDokanFileInfo info)
    {
        var result = info.Context is Handle { Sequential: not null }
            ? WithSequentialWriter(fileName, info, (_, writer) =>
            {
                if (offset < 0 || info.PagingIo || info.WriteToEndOfFile) return DokanResult.AccessDenied;
                writer.WriteAsync(buffer, offset, _session.Token).GetAwaiter().GetResult();
                return DokanResult.Success;
            })
            : WithWriter(fileName, info, (h, writer) =>
            {
                if (offset < 0 || info.PagingIo || info.WriteToEndOfFile) return DokanResult.AccessDenied;
                writer.WriteAsync(buffer, offset, _session.Token).GetAwaiter().GetResult();
                return DokanResult.Success;
            });
        bytesWritten = result == DokanResult.Success ? buffer.Length : 0;
        return result;
    }
    public NtStatus FlushFileBuffers(string fileName, IDokanFileInfo info)
        => info.Context is not Handle { WantsWrite: true }
            ? Run(() => DokanResult.Success)
            : info.Context is Handle { Sequential: not null }
                ? WithSequentialWriter(fileName, info, (h, writer) =>
                {
                    lock (_state) _refreshRequired = true;
                    var published = writer.FsyncAsync(_session.Token).GetAwaiter().GetResult();
                    return RefreshConfirmed(h, published.ContentGeneration, writer.DeclaredLength);
                })
                : WithWriter(fileName, info, (h, writer) =>
                {
                    // A failed call may have reached commit. Refuse stale metadata
                    // until exact generation and length are independently verified.
                    lock (_state) _refreshRequired = true;
                    long generation = writer.FlushAsync(_session.Token).GetAwaiter().GetResult();
                    int length = writer.GetLengthAsync(_session.Token).GetAwaiter().GetResult();
                    return RefreshConfirmed(h, generation, length);
                });

    private NtStatus RefreshConfirmed(Handle h, long generation, long length)
    {
        var fresh = _refresh!(_session.Token).GetAwaiter().GetResult();
        if (!fresh.Paths.TryGetValue(h.Entry.Path, out var current)
            || current.Signed?.FileScope is not { } scope || h.Entry.Signed?.FileScope is not { } previous
            || scope.File != previous.File || scope.ContentGeneration != generation || current.Length != length)
            return DokanResult.Error;
        lock (_state)
        {
            _session.Token.ThrowIfCancellationRequested();
            _view = fresh;
            _refreshRequired = false;
        }
        return DokanResult.Success;
    }

    private NtStatus WithSequentialWriter(string path, IDokanFileInfo info,
        Func<Handle, V8FuseKnownLengthWriteSession, NtStatus> action)
        => _openSequential is null ? DokanResult.AccessDenied : Run(() =>
        {
            if (info.Context is not Handle { Sequential: { } writer } h || info.DeletePending
                || !string.Equals(Normalize(path), h.Entry.Path, StringComparison.OrdinalIgnoreCase))
                return DokanResult.AccessDenied;
            lock (h.Io)
            {
                if (!_handles.ContainsKey(h)) return DokanResult.InvalidHandle;
                return action(h, writer);
            }
        });

    private bool IsWritable(Entry entry) => string.Equals(entry.Path, _writablePath, StringComparison.OrdinalIgnoreCase);

    private NtStatus WithWriter(string path, IDokanFileInfo info, Func<Handle, V8FuseWriteCoordinator, NtStatus> action)
        => _openWriter is null ? DokanResult.AccessDenied : Run(() =>
        {
            if (info.Context is not Handle { Writer: { } writer } h || info.DeletePending
                || !string.Equals(Normalize(path), h.Entry.Path, StringComparison.OrdinalIgnoreCase))
                return DokanResult.AccessDenied;
            lock (h.Io)
            {
                if (!_handles.ContainsKey(h)) return DokanResult.InvalidHandle;
                return action(h, writer);
            }
        });
    public NtStatus DeleteFile(string fileName, IDokanFileInfo info) => DokanResult.AccessDenied;
    public NtStatus DeleteDirectory(string fileName, IDokanFileInfo info) => DokanResult.AccessDenied;
    public NtStatus MoveFile(string oldName, string newName, bool replace, IDokanFileInfo info) => DokanResult.AccessDenied;
    public NtStatus SetEndOfFile(string fileName, long length, IDokanFileInfo info)
        => info.Context is Handle { Sequential: not null }
            ? WithSequentialWriter(fileName, info, (_, writer) =>
            {
                if (length < 0 || info.PagingIo) return DokanResult.AccessDenied;
                writer.DeclareLengthAsync(length, _session.Token).GetAwaiter().GetResult();
                return DokanResult.Success;
            })
            : WithWriter(fileName, info, (_, writer) =>
            {
                if (length < 0 || info.PagingIo) return DokanResult.AccessDenied;
                writer.SetLengthAsync(length, _session.Token).GetAwaiter().GetResult();
                return DokanResult.Success;
            });
    public NtStatus SetAllocationSize(string fileName, long length, IDokanFileInfo info) => DokanResult.AccessDenied;
    public NtStatus SetFileAttributes(string fileName, FileAttributes attributes, IDokanFileInfo info) => DokanResult.AccessDenied;
    public NtStatus SetFileTime(string fileName, DateTime? creationTime, DateTime? lastAccessTime,
        DateTime? lastWriteTime, IDokanFileInfo info) => DokanResult.AccessDenied;
    public NtStatus SetFileSecurity(string fileName, FileSystemSecurity security, AccessControlSections sections,
        IDokanFileInfo info) => DokanResult.AccessDenied;
    public NtStatus GetFileSecurity(string fileName, out FileSystemSecurity? security, AccessControlSections sections,
        IDokanFileInfo info) { security = null; return DokanResult.NotImplemented; }
    public NtStatus FindStreams(string fileName, out IList<FileInformation> streams, IDokanFileInfo info)
    { streams = []; return DokanResult.NotImplemented; }
    public NtStatus LockFile(string fileName, long offset, long length, IDokanFileInfo info) => DokanResult.NotImplemented;
    public NtStatus UnlockFile(string fileName, long offset, long length, IDokanFileInfo info) => DokanResult.NotImplemented;
    public NtStatus GetDiskFreeSpace(out long freeBytesAvailable, out long totalNumberOfBytes,
        out long totalNumberOfFreeBytes, IDokanFileInfo info)
    {
        freeBytesAvailable = totalNumberOfFreeBytes = 0;
        totalNumberOfBytes = _view.Paths.Values.Sum(e => e.Length);
        return DokanResult.Success;
    }
    public NtStatus GetVolumeInformation(out string volumeName, out FileSystemFeatures features,
        out string fileSystemName, out uint maximumComponentLength, IDokanFileInfo info)
    {
        volumeName = "CistaNAS V8 (read-only)";
        features = FileSystemFeatures.CasePreservedNames | FileSystemFeatures.ReadOnlyVolume;
        fileSystemName = "CistaNAS V8";
        maximumComponentLength = 255;
        return DokanResult.Success;
    }
    public NtStatus Mounted(string mountPoint, IDokanFileInfo info) => DokanResult.Success;
    public NtStatus Unmounted(IDokanFileInfo info) => DokanResult.Success;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        _session.Cancel();
        _logout.Dispose();
        ReleaseReaders();
        _session.Dispose();
    }
    private void ReleaseReaders()
    {
        var detached = new List<Handle>();
        lock (_state)
        {
            foreach (var h in _handles.Keys)
                if (_handles.TryRemove(h, out _)) detached.Add(h);
            CryptographicOperations.ZeroMemory(_group);
        }
        foreach (var h in detached) h.Dispose();
    }
    private NtStatus Run(Func<NtStatus> work)
    {
        if (Volatile.Read(ref _closed) != 0 || _session.IsCancellationRequested) return DokanResult.AccessDenied;
        try { return work(); }
        catch (ArgumentException) { return DokanResult.FileNotFound; }
        catch (OperationCanceledException) { return DokanResult.AccessDenied; }
        catch (ObjectDisposedException) { return DokanResult.AccessDenied; }
        catch (HttpRequestException e) when (e.StatusCode is System.Net.HttpStatusCode.NotFound) { return DokanResult.FileNotFound; }
        catch (Exception) { return DokanResult.Error; }
    }
    private static FileInformation Info(Entry entry)
    {
        bool directory = entry.Signed?.FileScope is null;
        int slash = entry.Path.LastIndexOf('/');
        return new() { FileName = entry.Path[(slash + 1)..], Attributes = FileAttributes.ReadOnly
            | (directory ? FileAttributes.Directory : 0), Length = entry.Length, CreationTime = Stamp,
            LastWriteTime = Stamp, LastAccessTime = Stamp };
    }
    private static string Parent(string path) => path.LastIndexOf('/') is int i && i >= 0 ? path[..i] : "";
    private static string Normalize(string name)
    {
        string path = name.Replace('\\', '/').Trim('/');
        if (path.Length == 0) return "";
        if (path.Length > 1024) throw new ArgumentException("Windows path exceeds the locked projection.");
        foreach (string part in path.Split('/'))
        {
            if (part.Length is < 1 or > 255 || part.EndsWith('.') || part.EndsWith(' ')
                || part.IndexOfAny(InvalidWindowsName) >= 0 || part.Any(char.IsControl))
                throw new ArgumentException("Unsupported Windows filename.");
            string stem = part.Split('.', 2)[0].ToUpperInvariant();
            if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
                || stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
                    && stem[3] is (>= '1' and <= '9') or '¹' or '²' or '³')
                throw new ArgumentException("Reserved Windows filename.");
        }
        return path;
    }
}
