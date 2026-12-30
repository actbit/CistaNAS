using System.Text;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>A bounded private mount adapter for an already authenticated path map.
/// Supplying this map is a fixture responsibility: server list hints do not authorize it.
/// The projection never persists names or invents a path binding on create/rename.</summary>
internal sealed class V8FuseNamedProjection : ILinuxFuseBackend, ILinuxFuseExactExistingAccess, IAsyncDisposable
{
    internal sealed record Binding(string Path, V8PinnedReadScope MinimumScope);
    internal sealed record VerifiedState(V8PinnedReadScope Scope, long Length);
    private const int MaxFiles = V8NamespaceProjection.MaxEntries;
    private const int MaxPathBytes = 1024;
    private const int MaxDepth = 16;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly Dictionary<string, Binding> _files = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<(string Name, bool Directory)>> _children = new(StringComparer.Ordinal);
    private readonly Dictionary<string, VerifiedState> _seen = new(StringComparer.Ordinal);
    private readonly object _stateGate = new();
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly SemaphoreSlim _volumeMutation = new(1, 1);
    private readonly Func<Binding, VerifiedState?> _getVerifiedState;
    private readonly CancellationToken _loginLifetime;
    private readonly Func<string, CancellationToken, Task<NewFile>>? _createRoot;
    private readonly Func<string, string, CancellationToken, Task<NewFile>>? _createChild;
    private readonly Func<string, string, CancellationToken, Task<NewFile>>? _createDeeper, _createNested;
    private readonly Func<Binding, string, CancellationToken, Task>? _moveFile;
    private readonly Func<Binding, Binding, CancellationToken, Task>? _replaceFile;
    private readonly Func<Binding, CancellationToken, Task>? _unlinkFile;
    private readonly Func<string, string, CancellationToken, Task>? _moveDirectory;
    private readonly Func<string, CancellationToken, Task>? _removeDirectory;
    private readonly Func<string, string, CancellationToken, Task>? _mkdirNested;
    private readonly Func<string, CancellationToken, Task>? _mkdirRoot;
    private readonly Func<string, string, CancellationToken, Task>? _mkdirChild;
    private readonly Func<Binding, string, CancellationToken, Task>? _renameRoot;
    private readonly Func<Binding, CancellationToken, Task>? _unlinkRoot;
    internal sealed record NewFile(V8FileDekContext File, V8FuseWriteCoordinator? Writer, IV8FuseRandomWriteHandle? Random = null);
    private readonly Func<VerifiedState, CancellationToken, Task<V8FuseWriteCoordinator>> _open;
    private readonly Func<VerifiedState, CancellationToken, Task<V8PinnedFileReader>>? _openRead;
    private readonly V8PinnedReadScope? _knownLengthTarget;
    private readonly bool _allowConsecutiveDifferential, _allowVolumeDifferential;
    private readonly Func<VerifiedState, CancellationToken, Task<V8FuseKnownLengthWriteSession>>? _openKnownLength;
    private readonly Func<VerifiedState, CancellationToken, Task<V8FuseRandomWriteSession>>? _openRandom;
    // Separate existing-file handles share a hard mount-wide bound. Each
    // random writer retains at most four dirty MiB; two slots cap the
    // simultaneous retained writer buffers at eight MiB. Each pending
    // initial creation owns its own unlisted path and volatile image.
    private const int MaxReadOnlyHandles = 16;
    internal const int MaxVolumeHandles = 2;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<ulong, OpenHandle> _handles = new();
    private ulong _next;
    private bool _disposed;

    internal V8FuseNamedProjection(string privateMountPoint, bool explicitIsolatedDirectIo,
        IReadOnlyList<Binding> independentlyAuthenticatedNames, Func<Binding, VerifiedState?> getVerifiedState,
        Func<VerifiedState, CancellationToken, Task<V8FuseWriteCoordinator>> open,
        CancellationToken loginLifetime = default,
        Func<string, CancellationToken, Task<NewFile>>? createRoot = null,
        IReadOnlyList<string>? authenticatedDirectories = null, Func<string, CancellationToken, Task>? mkdirRoot = null,
        Func<Binding, string, CancellationToken, Task>? renameRoot = null, Func<Binding, CancellationToken, Task>? unlinkRoot = null,
        Func<string, string, CancellationToken, Task<NewFile>>? createChild = null,
        Func<string, string, CancellationToken, Task>? mkdirChild = null,
        Func<string, string, CancellationToken, Task<NewFile>>? createDeeper = null,
        Func<VerifiedState, CancellationToken, Task<V8PinnedFileReader>>? openRead = null, bool readOnly = false,
        E2eeFusePlatform platform = E2eeFusePlatform.LinuxFuse3, V8PinnedReadScope? knownLengthTarget = null,
        Func<VerifiedState, CancellationToken, Task<V8FuseKnownLengthWriteSession>>? openKnownLength = null,
        Func<VerifiedState, CancellationToken, Task<V8FuseRandomWriteSession>>? openRandom = null,
        bool allowConsecutiveDifferential = false, bool allowVerifiedEmptyNamespace = false, bool allowVolumeDifferential = false,
        Func<string, string, CancellationToken, Task<NewFile>>? createNested = null,
        Func<string, string, CancellationToken, Task>? mkdirNested = null,
        Func<Binding, string, CancellationToken, Task>? moveFile = null,
        Func<Binding, CancellationToken, Task>? unlinkFile = null,
        Func<string, string, CancellationToken, Task>? moveDirectory = null,
        Func<string, CancellationToken, Task>? removeDirectory = null,
        Func<Binding, Binding, CancellationToken, Task>? replaceFile = null)
    {
        bool supported = platform == E2eeFusePlatform.LinuxFuse3 && OperatingSystem.IsLinux()
            || platform == E2eeFusePlatform.MacFuse && OperatingSystem.IsMacOS() && (readOnly || allowVolumeDifferential)
            || platform == E2eeFusePlatform.WindowsDokan && OperatingSystem.IsWindows() && !readOnly && allowVolumeDifferential;
        if (!explicitIsolatedDirectIo || !supported || !Path.IsPathFullyQualified(privateMountPoint))
            throw new NotSupportedException("An explicitly supported, independently verified V8 projection is required.");
        ArgumentNullException.ThrowIfNull(independentlyAuthenticatedNames);
        _loginLifetime = loginLifetime;
        _createRoot = createRoot;
        _createChild = createChild;
        _createDeeper = createDeeper;
        _createNested = createNested;
        _mkdirNested = mkdirNested;
        _mkdirRoot = mkdirRoot;
        _mkdirChild = mkdirChild;
        _renameRoot = renameRoot;
        _moveFile = moveFile;
        _replaceFile = replaceFile;
        if (replaceFile is not null && (readOnly || !allowVolumeDifferential || moveFile is null || unlinkFile is null))
            throw new ArgumentException("A private writable volume with explicit replacement capability is required.");
        _unlinkRoot = unlinkRoot;
        _unlinkFile = unlinkFile;
        _moveDirectory = moveDirectory;
        _removeDirectory = removeDirectory;
        _getVerifiedState = getVerifiedState ?? throw new ArgumentNullException(nameof(getVerifiedState));
        _open = open ?? throw new ArgumentNullException(nameof(open));
        _openRead = openRead;
        if (knownLengthTarget is null && !allowVolumeDifferential && (openKnownLength is not null || openRandom is not null || allowConsecutiveDifferential)
            || knownLengthTarget is not null && (readOnly || platform != E2eeFusePlatform.LinuxFuse3
                || knownLengthTarget.ContentGeneration < 2 || openKnownLength is null && !allowConsecutiveDifferential)
            || allowConsecutiveDifferential && (!allowVolumeDifferential && knownLengthTarget?.ContentGeneration < 3
                || openKnownLength is not null || openRandom is null)
            || allowVolumeDifferential && (!allowConsecutiveDifferential || knownLengthTarget is not null || readOnly
                || platform is not (E2eeFusePlatform.LinuxFuse3 or E2eeFusePlatform.WindowsDokan or E2eeFusePlatform.MacFuse)))
            throw new ArgumentException("An explicitly writable verified platform and its exact writer factory are required.");
        _allowConsecutiveDifferential = allowConsecutiveDifferential;
        _allowVolumeDifferential = allowVolumeDifferential;
        _openRandom = openRandom;
        _knownLengthTarget = knownLengthTarget;
        _openKnownLength = openKnownLength;
        // A verified, genuinely empty catalog is a valid mount after unlinking
        // its final file. Only the authenticated owner-mount adapter opts in,
        // never an unchecked or incomplete name map.
        if (allowVerifiedEmptyNamespace && (independentlyAuthenticatedNames.Count != 0
            || authenticatedDirectories is { Count: > 0 } || !loginLifetime.CanBeCanceled || openRead is null
            || knownLengthTarget is not null))
            throw new ArgumentException("An authenticated empty namespace and live read session are required.");
        if (independentlyAuthenticatedNames.Count > MaxFiles
            || independentlyAuthenticatedNames.Count == 0 && createRoot is null && mkdirRoot is null
                && authenticatedDirectories is not { Count: > 0 } && !allowVerifiedEmptyNamespace
            || authenticatedDirectories is { Count: > MaxFiles })
            throw new ArgumentException("The fixture name map exceeds its bounded size.");
        var aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var ids = new HashSet<Guid>();
        Guid? deployment = null, volume = null;
        _children[""] = [];
        foreach (string directory in authenticatedDirectories ?? [])
        {
            string path = Validate(directory);
            if (path.Length == 0) throw new InvalidDataException("The implicit V8 root cannot be a directory entry.");
            string parent = "";
            foreach (var leaf in path.Split('/'))
            {
                string next = parent.Length == 0 ? leaf : parent + "/" + leaf;
                if (aliases.TryGetValue(next, out var alias) && alias != next)
                    throw new InvalidDataException("V8 path would alias on a case-insensitive client.");
                aliases[next] = next;
                if (_children.TryAdd(next, [])) _children[parent].Add((leaf, true));
                parent = next;
            }
        }
        foreach (var entry in independentlyAuthenticatedNames)
        {
            if (entry?.MinimumScope is not { ContentGeneration: > 0, File: { KeyEpoch: > 0 } file }
                || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty
                || !ids.Add(file.FileId)
                || (deployment.HasValue && (file.DeploymentId != deployment || file.VolumeId != volume)))
                throw new InvalidDataException("Name bindings must refer to distinct authenticated files in a single volume.");
            deployment = file.DeploymentId;
            volume = file.VolumeId;
            string path = Validate(entry.Path);
            if (path.Length == 0 || _files.ContainsKey(path) || _children.ContainsKey(path))
                throw new InvalidDataException("Conflicting V8 file and directory names.");
            string[] parts = path.Split('/');
            string parent = "";
            for (int n = 0; n < parts.Length; n++)
            {
                string next = parent.Length == 0 ? parts[n] : parent + "/" + parts[n];
                if (aliases.TryGetValue(next, out var alias) && alias != next)
                    throw new InvalidDataException("V8 path would alias on a case-insensitive client.");
                aliases[next] = next;
                bool dir = n != parts.Length - 1;
                if (dir)
                {
                    if (_files.ContainsKey(next)) throw new InvalidDataException("A V8 file cannot be a parent directory.");
                    if (_children.TryAdd(next, [])) _children[parent].Add((parts[n], true));
                }
                else _children[parent].Add((parts[n], false));
                parent = next;
            }
            _files.Add(path, entry);
        }
        if (_allowVolumeDifferential && _files.Count + _children.Count - 1 > V8NamespaceProjection.MaxEntries)
            throw new InvalidDataException("The authenticated V8 namespace exceeds its bounded size.");
        if (_knownLengthTarget is not null && !_files.Values.Any(b => b.MinimumScope.File == _knownLengthTarget.File))
            throw new InvalidDataException("The known-length target must be in the independently verified path map.");
        Options = new() { MountPoint = privateMountPoint, CommitOnRelease = false, ReadOnly = readOnly, Platform = platform };
    }

    public E2eeFuseMountOptions Options { get; }
    internal bool HasActiveHandle => !_handles.IsEmpty;
    // A verified volume mount may keep an unrelated pinned read open during a
    // signed namespace operation. Preserve the conservative fence for writes,
    // pending creates, the exact source/destination, and affected descendants.
    // The actual mutation rechecks this under the lifecycle gate.
    internal bool HasConflictingNamespaceHandle(string source, string? destination = null)
    {
        if (!_allowVolumeDifferential) return HasActiveHandle;
        static bool AtOrBelow(string path, string root) => string.Equals(path, root, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(root + "/", StringComparison.OrdinalIgnoreCase);
        return _handles.Values.Any(h => h.Write || h.NewIdentity is not null || h.ReadOnly is null
            || AtOrBelow(h.Path, source) || destination is not null && AtOrBelow(h.Path, destination));
    }
    // Only a verified, established random writer on the exact source node
    // may survive a non-replacing file move. All other conflicting handles
    // (pending initial creates, destination/descendant handles, unrelated
    // writers, directory moves and replacement) keep the existing fence.
    private bool IsMovableSourceWriter(OpenHandle h, string source) =>
        _allowVolumeDifferential && _moveFile is not null && h.Write && h.Random is not null
        && h.NewIdentity is null && string.Equals(h.Path, source, StringComparison.Ordinal);
    internal bool HasConflictingFileMoveHandle(string source, string destination, bool replacing)
    {
        if (!_allowVolumeDifferential || _moveFile is null || replacing)
            return HasConflictingNamespaceHandle(source, destination);
        static bool AtOrBelow(string path, string root) => string.Equals(path, root, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(root + "/", StringComparison.OrdinalIgnoreCase);
        return _handles.Values.Any(h => !IsMovableSourceWriter(h, source)
            && (h.Write || h.NewIdentity is not null || h.ReadOnly is null
                || AtOrBelow(h.Path, source) || AtOrBelow(h.Path, destination)));
    }
    // Test/diagnostic measurement at completed kernel request boundaries.
    internal int RetainedDirtyPageBytes => _handles.Values.Sum(h => h.Random switch
    {
        V8FuseRandomWriteSession s => s.RetainedDirtyBytes,
        V8FuseConsecutiveRandomHandle c => c.RetainedDirtyBytes,
        _ => 0
    });
    internal int RetainedInitialPlainCapacityBytes => _handles.Values.Sum(h => h.Writer?.RetainedPlainCapacity ?? 0);
    internal int RetainedWritePlainCapacityBytes => RetainedInitialPlainCapacityBytes + RetainedDirtyPageBytes;
    internal int RetainedAuthenticatedCacheBytes => _handles.Values.Sum(h => h.ReadOnly?.RetainedAuthenticatedCacheBytes ?? 0);

    // Caller holds both lifecycle and state gates. A reserved name is not
    // listed before a confirmed save, but still occupies one local slot.
    private bool IsNamespaceAtCapacity()
        => _allowVolumeDifferential && _files.Count + _children.Count - 1
            + _handles.Values.Count(h => h.NewIdentity is not null && !_files.ContainsKey(h.Path))
            >= V8NamespaceProjection.MaxEntries;

    // Called with the lifecycle gate held, before any remote open or mutation.
    // Never share uncommitted data between handles, even through a case alias.
    // A confirmed writer may admit a separate independently pinned reader.
    // An unconfirmed or newly dirtied writer and all second writers stay fenced.
    private void CheckOpenCapacity(string name, bool write, bool create, bool concurrentReaders)
    {
        int max = _allowVolumeDifferential ? MaxVolumeHandles : concurrentReaders ? MaxReadOnlyHandles : 1;
        if (_allowVolumeDifferential && create && _handles.Values.Any(h => h.NewIdentity is not null
                && string.Equals(h.Path, name, StringComparison.OrdinalIgnoreCase)))
            throw new E2eeFileExistsException();
        if (_handles.Count >= max || _allowVolumeDifferential &&
            _handles.Values.Any(h => string.Equals(h.Path, name, StringComparison.OrdinalIgnoreCase)
                && (write || h.Write && (!h.PeerReadable || _openRead is null || create))))
            throw new E2eeConflictException("The bounded V8 open-handle or exclusive file limit was reached.");
    }

    private ulong Register(OpenHandle entry)
    {
        if (!_handles.TryAdd(entry.Id, entry)) throw new IOException("Duplicate V8 handle.");
        return entry.Id;
    }

    // The lifecycle gate is always nested inside the volume mutation gate.
    // This serializes catalog snapshots/open/close with publishing, but keeps
    // separate open descriptors and their uncommitted buffers independent.
    private async Task EnterLifecycleAsync(CancellationToken ct = default)
    {
        if (_allowVolumeDifferential) await _volumeMutation.WaitAsync(ct);
        try { await _lifecycle.WaitAsync(ct); }
        catch { if (_allowVolumeDifferential) _volumeMutation.Release(); throw; }
    }
    private void ExitLifecycle()
    {
        _lifecycle.Release();
        if (_allowVolumeDifferential) _volumeMutation.Release();
    }

    public Task<E2eeFuseStat> GetAttrAsync(string path, CancellationToken ct = default)
    {
        _loginLifetime.ThrowIfCancellationRequested();
        ct.ThrowIfCancellationRequested();
        string name = Validate(path);
        lock (_stateGate)
            return Task.FromResult(_children.ContainsKey(name)
                ? Stat(name, true, 0) : Stat(name, false, VisibleLocalLength(name)));
    }

    public E2eeFuseStat GetOpenFileAttr(ulong handle)
    {
        var active = Get(handle);
        if (active.Random is { } random) return Stat(active.Path, false, random.Length);
        if (active.Sequential is { } sequential)
            return Stat(active.Path, false, sequential.DeclaredLength >= 0 ? sequential.DeclaredLength : Resolve(active.Path).Length);
        return Stat(active.Path, false, active.ReadOnly?.Length ?? active.Writer!.GetLengthAsync().GetAwaiter().GetResult());
    }

    public Task<IReadOnlyList<E2eeFuseDirectoryEntry>> ReadDirAsync(string path, CancellationToken ct = default)
    {
        _loginLifetime.ThrowIfCancellationRequested();
        string parent = Validate(path);
        lock (_stateGate)
        {
            if (!_children.TryGetValue(parent, out var entries)) throw new DirectoryNotFoundException();
            var result = new List<E2eeFuseDirectoryEntry>(entries.Count);
            foreach (var entry in entries.OrderBy(e => e.Name, StringComparer.Ordinal))
            {
                ct.ThrowIfCancellationRequested();
                string full = parent.Length == 0 ? entry.Name : parent + "/" + entry.Name;
                result.Add(new(entry.Name, entry.Directory, entry.Directory ? 0 : VisibleLocalLength(full),
                    DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
            }
            return Task.FromResult<IReadOnlyList<E2eeFuseDirectoryEntry>>(result.AsReadOnly());
        }
    }

    public Task<ulong> OpenAsync(string path, bool write, bool create, bool truncate,
        CancellationToken ct = default, bool exclusive = false)
        => OpenCoreAsync(path, write, create, truncate, ct, exclusive, append: false);

    internal Task<ulong> OpenCreatedAsync(string path, bool truncate, bool exclusive, bool append,
        CancellationToken ct = default)
        => OpenCoreAsync(path, true, true, truncate, ct, exclusive, append);

    private async Task<ulong> OpenCoreAsync(string path, bool write, bool create, bool truncate,
        CancellationToken ct, bool exclusive, bool append)
    {
        await EnterLifecycleAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _loginLifetime.ThrowIfCancellationRequested();
            string name = Validate(path);
            if (Options.ReadOnly && (write || create || truncate)) throw new UnauthorizedAccessException();
            if (truncate && !write) throw new UnauthorizedAccessException();
            bool concurrentReaders = Options.ReadOnly && Options.Platform == E2eeFusePlatform.LinuxFuse3 && _openRead is not null;
            CheckOpenCapacity(name, write, create, concurrentReaders);
            int separator = name.LastIndexOf('/');
            string parent = separator < 0 ? "" : name[..separator];
            string leaf = separator < 0 ? name : name[(separator + 1)..];
            int firstParentSeparator = parent.IndexOf('/');
            bool deeper = firstParentSeparator >= 0 && firstParentSeparator == parent.LastIndexOf('/');
            bool canCreate = leaf.Length > 0 && (separator < 0 ? _createRoot is not null
                : _createNested is not null || (firstParentSeparator < 0 ? _createChild is not null : deeper && _createDeeper is not null));
            bool exists;
            lock (_stateGate)
            {
                if (_children.ContainsKey(name)) throw new E2eePathIsDirectoryException();
                exists = _files.ContainsKey(name);
                if (exists && write && (_allowVolumeDifferential || _knownLengthTarget is not null && _files[name].MinimumScope.File == _knownLengthTarget.File))
                    throw new NotSupportedException("The selected sequential file requires its exact O_WRONLY existing access.");
                if (exists && create && exclusive) throw new E2eeFileExistsException();
                if (!exists && create && canCreate)
                {
                    if (!_children.TryGetValue(parent, out var children)) throw new DirectoryNotFoundException();
                    if (children.Any(e => string.Equals(e.Name, leaf, StringComparison.OrdinalIgnoreCase)))
                        throw new E2eeFileExistsException();
                    if (_files.Count >= MaxFiles || IsNamespaceAtCapacity()) throw new V8FuseWriteLimitException();
                }
            }
            // A verified read open obtains only the pinned descriptor. It must
            // never materialize the baseline or acquire an owner save coordinator.
            if (exists && !write && !create && _openRead is not null)
            {
                var reader = await _openRead(Resolve(name), ct);
                try
                {
                    ct.ThrowIfCancellationRequested();
                    _loginLifetime.ThrowIfCancellationRequested();
                    var entry = new OpenHandle(checked(++_next), name, false, null, null, reader);
                    return Register(entry);
                }
                catch { reader.Dispose(); throw; }
            }
            // Do not enter the legacy coordinator on a missing path when other
            // independent verified readers are already open.
            if (concurrentReaders) throw new FileNotFoundException("The V8 path is not in the signed projection.");
            V8FileDekContext? created = null;
            V8FuseWriteCoordinator opened;
            if (!exists && create)
            {
                if (!write) throw new UnauthorizedAccessException();
                if (!canCreate) throw new NotSupportedException("Only explicitly enabled root or root-directory child names can be created.");
                var pending = separator < 0 ? await _createRoot!(leaf, ct)
                    : _createNested is not null ? await _createNested(parent, leaf, ct)
                    : deeper ? await _createDeeper!(parent, leaf, ct) : await _createChild!(parent, leaf, ct);
                created = pending.File;
                if (pending.Random is { } initial)
                {
                    try
                    {
                        if (pending.Writer is not null || initial.Target != new V8PinnedReadScope(pending.File, 1))
                            throw new InvalidDataException("The new random handle is not the exact initial file.");
                        if (truncate) await initial.SetLengthAsync(0, ct);
                        ct.ThrowIfCancellationRequested();
                        _loginLifetime.ThrowIfCancellationRequested();
                        return Register(new(checked(++_next), name, write, null, created, Random: initial, Append: append));
                    }
                    catch { await initial.DisposeAsync(); throw; }
                }
                opened = pending.Writer ?? throw new InvalidDataException("The initial file has no authorized writer.");
            }
            else opened = await _open(Resolve(name), ct);
            try
            {
                if (truncate) await opened.SetLengthAsync(0, ct);
                ct.ThrowIfCancellationRequested();
                return Register(new(checked(++_next), name, write, opened, created));
            }
            catch { await opened.DisposeAsync(); throw; }
        }
        finally { ExitLifecycle(); }
    }

    public async Task<ulong> OpenExistingAsync(string path, bool write, bool writeOnly, bool truncate,
        CancellationToken ct = default, bool append = false)
    {
        if (write && append && (!_allowConsecutiveDifferential || _knownLengthTarget is null && !_allowVolumeDifferential))
            throw new NotSupportedException("Append requires the explicitly bound private differential file.");
        if (!write || _knownLengthTarget is null && !_allowVolumeDifferential)
            return await OpenAsync(path, write, create: false, truncate, ct);
        string name = Validate(path);
        bool selected;
        lock (_stateGate)
            selected = _files.TryGetValue(name, out var binding) && (_allowVolumeDifferential || binding.MinimumScope.File == _knownLengthTarget!.File);
        if (!selected)
        {
            if (append) throw new NotSupportedException("Append requires the explicitly bound private differential file.");
            return await OpenAsync(path, write, create: false, truncate, ct);
        }
        bool useRandom = _openRandom is not null && (_allowConsecutiveDifferential || !writeOnly || truncate);
        if (!useRandom && (!writeOnly || truncate))
            throw new NotSupportedException("Sequential replacement requires non-append O_WRONLY and explicit ftruncate.");
        await EnterLifecycleAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _loginLifetime.ThrowIfCancellationRequested();
            CheckOpenCapacity(name, write: true, create: false, concurrentReaders: false);
            var before = Resolve(name);
            if (_allowVolumeDifferential ? before.Scope.ContentGeneration < 1
                : before.Scope.File != _knownLengthTarget!.File
                    || (_allowConsecutiveDifferential
                        ? before.Scope.ContentGeneration < _knownLengthTarget.ContentGeneration - 1
                        : before.Scope.ContentGeneration != _knownLengthTarget.ContentGeneration - 1))
                throw new E2eeConflictException("The exact existing generation changed.");
            var target = _allowConsecutiveDifferential
                ? new V8PinnedReadScope(before.Scope.File, checked(before.Scope.ContentGeneration + 1)) : _knownLengthTarget!;
            if (useRandom)
            {
                var random = await _openRandom!(before, ct);
                try
                {
                    if (random.Target != target) throw new InvalidDataException("Wrong private random target.");
                    if (truncate) await random.SetLengthAsync(0, ct);
                    ct.ThrowIfCancellationRequested();
                    _loginLifetime.ThrowIfCancellationRequested();
                    IV8FuseRandomWriteHandle handle = _allowConsecutiveDifferential
                        ? new V8FuseConsecutiveRandomHandle(random,
                            (scope, length, token) => _openRandom!(new(scope, length), token), _loginLifetime)
                        : random;
                    return Register(new(checked(++_next), name, true, null, null, Random: handle, Append: append));
                }
                catch { await random.DisposeAsync(); throw; }
            }
            var writer = await _openKnownLength!(before, ct);
            try
            {
                ct.ThrowIfCancellationRequested();
                _loginLifetime.ThrowIfCancellationRequested();
                if (writer.Target != _knownLengthTarget)
                    throw new InvalidDataException("The sequential session is not bound to the exact target.");
                return Register(new(checked(++_next), name, true, null, null, Sequential: writer));
            }
            catch { await writer.DisposeAsync(); throw; }
        }
        finally { ExitLifecycle(); }
    }

    public async Task<int> ReadAsync(ulong handle, Memory<byte> buffer, long offset, CancellationToken ct = default)
    {
        // Reading a confirmed random handle can lazily rebase it using a
        // fresh verified catalog; serialize that snapshot with other saves.
        if (_allowVolumeDifferential) await _volumeMutation.WaitAsync(ct);
        try
        {
            var active = Get(handle);
            if (_allowVolumeDifferential && active.Random is not null && active.NewIdentity is not null)
                active = await RebaseCreatedFileForMutationAsync(handle, ct);
            if (active.Sequential is not null) throw new UnauthorizedAccessException();
            if (active.Random is { } random) return await random.ReadAsync(buffer, offset, ct);
            return await (active.ReadOnly is { } reader ? reader.ReadAsync(offset, buffer, ct).AsTask()
                : active.Writer!.ReadAsync(buffer, offset, ct));
        }
        finally { if (_allowVolumeDifferential) _volumeMutation.Release(); }
    }
    public Task WriteAsync(ulong handle, ReadOnlyMemory<byte> buffer, long offset, CancellationToken ct = default)
        => WithVolumeMutationAsync(async () =>
        {
            var active = await RebaseCreatedFileForMutationAsync(handle, ct);
            // Close the admission fence before potentially staging any new bytes.
            if (active.PeerReadable) _handles[handle] = active = active with { PeerReadable = false };
            await (active.Random is { } random ? (active.Append ? random.AppendAsync(buffer, ct) : random.WriteAsync(buffer, offset, ct))
                : active.Sequential is { } sequential ? sequential.WriteAsync(buffer, offset, ct)
                : RequireWrite(handle).WriteAsync(buffer, offset, ct));
        }, ct);

    public Task TruncateAsync(ulong handle, long length, CancellationToken ct = default)
        => WithVolumeMutationAsync(async () =>
        {
            var active = await RebaseCreatedFileForMutationAsync(handle, ct);
            // Close the admission fence before potentially staging any new bytes.
            if (active.PeerReadable) _handles[handle] = active = active with { PeerReadable = false };
            await (active.Random is { } random ? random.SetLengthAsync(length, ct)
                : active.Sequential is { } sequential ? sequential.DeclareLengthAsync(length, ct)
                : RequireWrite(handle).SetLengthAsync(length, ct));
        }, ct);

    private async Task WithVolumeMutationAsync(Func<Task> action, CancellationToken ct)
    {
        if (!_allowVolumeDifferential) { await action(); return; }
        // No queued mutation may slip between the confirmed G1 creation
        // and the first scoped bootstrap/rebase of that same OS handle.
        await _volumeMutation.WaitAsync(ct);
        try { await action(); }
        finally { _volumeMutation.Release(); }
    }

    // A newly created G1 file may stay open across fsync. Rebase only
    // when another mutation needs it, never fail an already acknowledged
    // create because an independent bootstrap capability is unavailable.
    private async Task<OpenHandle> RebaseCreatedFileForMutationAsync(ulong handle, CancellationToken ct)
    {
        var active = Get(handle);
        if (!_allowVolumeDifferential || active.NewIdentity is null) return active;
        lock (_stateGate)
            if (!_files.ContainsKey(active.Path)) return active;
        await _lifecycle.WaitAsync(ct);
        try
        {
            active = Get(handle);
            if (active.NewIdentity is null) return active;
            var prior = Resolve(active.Path);
            if (prior.Scope.File != active.NewIdentity || prior.Scope.ContentGeneration != 1
                || (active.Writer is null) == (active.Random is null)
                || active.Random is { } initial && (initial.Target != prior.Scope || initial.Length != prior.Length))
                throw new E2eeConflictException("The acknowledged initial creation is no longer the exact G1 file.");
            var next = await _openRandom!(prior, ct);
            try
            {
                if (next.Target != new V8PinnedReadScope(prior.Scope.File, 2))
                    throw new InvalidDataException("Wrong scoped initial bootstrap target.");
                ct.ThrowIfCancellationRequested();
                _loginLifetime.ThrowIfCancellationRequested();
                if (active.Random is { } initialRandom) await initialRandom.DisposeAsync();
                else await active.Writer!.DisposeAsync();
                var consecutive = new V8FuseConsecutiveRandomHandle(next,
                    (scope, length, token) => _openRandom!(new(scope, length), token), _loginLifetime);
                return _handles[handle] = active with { Writer = null, NewIdentity = null, Random = consecutive };
            }
            catch { await next.DisposeAsync(); throw; }
        }
        finally { _lifecycle.Release(); }
    }
    public Task FsyncAsync(ulong handle, CancellationToken ct = default)
        => WithVolumeMutationAsync(async () =>
        {
            var active = Get(handle);
            if (active.Random is { } random) await ConfirmRandomAsync(active, random, ct);
            else if (active.Sequential is { } sequential) await sequential.FsyncAsync(ct);
            else await FlushCoreAsync(handle, ct);
        }, ct);

    private async Task ConfirmRandomAsync(OpenHandle active, IV8FuseRandomWriteHandle random, CancellationToken ct)
    {
        // Only a successful confirmed save opens the peer read fence. The
        // lifecycle gate is nested under this same volume mutation gate, so
        // a peer cannot race an uncertain or in-progress publication.
        if (active.PeerReadable) _handles[active.Id] = active = active with { PeerReadable = false };
        var confirmed = await random.FsyncAsync(ct);
        if (active.NewIdentity is { } created)
        {
            if (confirmed != new V8PinnedReadScope(created, 1))
                throw new InvalidDataException("An initial random file requires the exact G1 receipt.");
            RegisterCreatedFile(active, created);
        }
        if (_allowVolumeDifferential && _openRead is not null)
            _handles[active.Id] = active with { PeerReadable = true };
    }

    public Task FlushAsync(ulong handle, CancellationToken ct = default)
        => WithVolumeMutationAsync(() => FlushCoreAsync(handle, ct), ct);

    private async Task FlushCoreAsync(ulong handle, CancellationToken ct)
    {
        var active = Get(handle);
        if (!active.Write || active.Sequential is not null) return;
        if (active.Random is { } random)
        {
            // The explicit mutable volume uses the same confirmed publication
            // for ordinary close/flush as fsync. The older isolated one-shot
            // private writers retain their explicit-fsync-only contract.
            if (_allowVolumeDifferential) await ConfirmRandomAsync(active, random, ct);
            return;
        }
        long generation = await active.Writer!.FlushAsync(ct);
        if (active.NewIdentity is { } file)
        {
            if (generation < 1) throw new InvalidDataException("A new path requires a confirmed generation.");
            RegisterCreatedFile(active, file);
        }
    }

    private void RegisterCreatedFile(OpenHandle active, V8FileDekContext file)
    {
        lock (_stateGate)
        {
            // Only after an owner-signed receipt: readers never see an unconfirmed path.
            if (_files.TryAdd(active.Path, new(active.Path, new(file, 1))))
            {
                int separator = active.Path.LastIndexOf('/');
                string parent = separator < 0 ? "" : active.Path[..separator];
                string leaf = separator < 0 ? active.Path : active.Path[(separator + 1)..];
                _children[parent].Add((leaf, false));
            }
        }
    }

    private static async ValueTask DisposeHandleAsync(OpenHandle value)
    {
        if (value.ReadOnly is { } reader) reader.Dispose();
        if (value.Writer is { } writer) await writer.DisposeAsync();
        if (value.Sequential is { } sequential) await sequential.DisposeAsync();
        if (value.Random is { } random) await random.DisposeAsync();
    }

    public async Task ReleaseAsync(ulong handle)
    {
        await EnterLifecycleAsync();
        try
        {
            if (_handles.TryGetValue(handle, out var value))
                try { await DisposeHandleAsync(value); }
                finally { _handles.TryRemove(handle, out _); }
        }
        finally { ExitLifecycle(); }
    }

    public async ValueTask DisposeAsync()
    {
        await EnterLifecycleAsync();
        try
        {
            _disposed = true;
            // Dispose all independent handles even if one failed to close.
            List<Exception> errors = [];
            foreach (ulong id in _handles.Keys)
                if (_handles.TryRemove(id, out var value))
                    try { await DisposeHandleAsync(value); }
                    catch (Exception error) { errors.Add(error); }
            if (errors.Count > 0) throw new AggregateException(errors);
        }
        finally { ExitLifecycle(); }
    }

    public async Task MkdirAsync(string path, CancellationToken ct = default)
    {
        _loginLifetime.ThrowIfCancellationRequested();
        string name = Validate(path);
        int separator = name.LastIndexOf('/');
        string parent = separator < 0 ? "" : name[..separator];
        string leaf = separator < 0 ? name : name[(separator + 1)..];
        if (leaf.Length == 0 || (separator < 0 ? _mkdirRoot is null : _mkdirNested is null && (_mkdirChild is null || parent.Contains('/'))))
            throw new NotSupportedException("Only explicitly enabled root or root-directory child mkdir is supported.");
        await EnterLifecycleAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _loginLifetime.ThrowIfCancellationRequested();
            lock (_stateGate)
            {
                if (!_children.TryGetValue(parent, out var entries)) throw new DirectoryNotFoundException();
                if (entries.Any(e => string.Equals(e.Name, leaf, StringComparison.OrdinalIgnoreCase))
                    || _handles.Values.Any(pending => pending.NewIdentity is not null && string.Equals(pending.Path, name, StringComparison.OrdinalIgnoreCase)))
                    throw new E2eeFileExistsException();
                if (IsNamespaceAtCapacity()) throw new V8FuseWriteLimitException();
            }
            if (separator < 0) await _mkdirRoot!(leaf, ct);
            else if (_mkdirNested is not null) await _mkdirNested(parent, leaf, ct);
            else await _mkdirChild!(parent, leaf, ct);
            lock (_stateGate)
            {
                _children.Add(name, []);
                _children[parent].Add((leaf, true));
            }
        }
        finally { ExitLifecycle(); }
    }
    public async Task RmdirAsync(string path, CancellationToken ct = default)
    {
        string name = Validate(path);
        if (name.Length == 0 || _removeDirectory is null) throw new NotSupportedException("Directory removal is unavailable.");
        int split = name.LastIndexOf('/');
        string parent = split < 0 ? "" : name[..split], leaf = name[(split + 1)..];
        await EnterLifecycleAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _loginLifetime.ThrowIfCancellationRequested();
            lock (_stateGate)
            {
                if (HasConflictingNamespaceHandle(name)) throw new E2eeConflictException("Close the conflicting file handle before directory removal.");
                if (!_children.TryGetValue(name, out var kids)) throw new DirectoryNotFoundException();
                if (kids.Count != 0) throw new E2eeDirectoryNotEmptyException();
            }
            await _removeDirectory(name, ct);
            lock (_stateGate)
            {
                _children.Remove(name);
                _children[parent].Remove((leaf, true));
            }
        }
        finally { ExitLifecycle(); }
    }
    public async Task UnlinkAsync(string path, CancellationToken ct = default)
    {
        string name = Validate(path);
        if (name.Length == 0 || _unlinkFile is null && (_unlinkRoot is null || name.Contains('/')))
            throw new NotSupportedException("Only explicitly enabled file unlink is supported.");
        int split = name.LastIndexOf('/');
        string parent = split < 0 ? "" : name[..split], leaf = name[(split + 1)..];
        await EnterLifecycleAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _loginLifetime.ThrowIfCancellationRequested();
            Binding binding;
            lock (_stateGate)
            {
                if (HasConflictingNamespaceHandle(name)) throw new E2eeConflictException("Close the conflicting file handle before unlinking.");
                if (_children.ContainsKey(name)) throw new E2eePathIsDirectoryException();
                if (!_files.TryGetValue(name, out var existing)) throw new FileNotFoundException();
                binding = existing;
            }
            if (_unlinkFile is not null) await _unlinkFile(binding, ct);
            else await _unlinkRoot!(binding, ct);
            lock (_stateGate)
            {
                _files.Remove(name);
                _seen.Remove(name);
                _children[parent].Remove((leaf, false));
            }
        }
        finally { ExitLifecycle(); }
    }
    public async Task RenameAsync(string sourcePath, string destinationPath, bool replace, CancellationToken ct = default)
    {
        string source = Validate(sourcePath), dest = Validate(destinationPath);
        if (source.Length == 0 || dest.Length == 0 || _moveDirectory is null && _moveFile is null
            && (_renameRoot is null || replace || source.Contains('/') || dest.Contains('/')))
            throw new NotSupportedException("Only explicitly enabled rename without replacement is supported.");
        int sourceSplit = source.LastIndexOf('/'), destSplit = dest.LastIndexOf('/');
        string sourceParent = sourceSplit < 0 ? "" : source[..sourceSplit], sourceLeaf = source[(sourceSplit + 1)..];
        string destParent = destSplit < 0 ? "" : dest[..destSplit], destLeaf = dest[(destSplit + 1)..];
        await EnterLifecycleAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _loginLifetime.ThrowIfCancellationRequested();
            Binding? binding = null, replacement = null;
            string[] subtreeDirs = [], subtreeFiles = [];
            bool directory;
            string prefix = source + "/";
            string Remap(string old) => dest + old[source.Length..];
            lock (_stateGate)
            {
                directory = _children.ContainsKey(source);
                if (directory)
                {
                    if (HasConflictingNamespaceHandle(source, dest))
                        throw new E2eeConflictException("Close the conflicting file handle before renaming.");
                    if (_moveDirectory is null) throw new NotSupportedException("Directory moves are unavailable.");
                    if (source == dest) return;
                    if (dest.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                        throw new ArgumentException("Cannot move a directory into its own subtree.");
                    subtreeDirs = _children.Keys.Where(k => k == source || k.StartsWith(prefix, StringComparison.Ordinal)).ToArray();
                    subtreeFiles = _files.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToArray();
                    // Validate every resulting path, not merely the moved node.
                    var movedKeys = subtreeDirs.Concat(subtreeFiles).ToHashSet(StringComparer.Ordinal);
                    var untouched = _children.Keys.Concat(_files.Keys).Where(k => !movedKeys.Contains(k))
                        .ToHashSet(StringComparer.OrdinalIgnoreCase);
                    foreach (var k in movedKeys)
                        if (!untouched.Add(Validate(Remap(k)))) throw new E2eeFileExistsException();
                }
                else
                {
                    if (!_files.TryGetValue(source, out binding)) throw new FileNotFoundException();
                    if (_moveFile is null && (_renameRoot is null || replace || source.Contains('/') || dest.Contains('/')))
                        throw new NotSupportedException("File moves are unavailable.");
                    if (_moveFile is not null && source == dest) return;
                }
                if (!_children.TryGetValue(destParent, out var siblings)) throw new DirectoryNotFoundException();
                bool linkedMove = directory ? _moveDirectory is not null : _moveFile is not null;
                if (siblings.Any(e => string.Equals(e.Name, destLeaf, StringComparison.OrdinalIgnoreCase)
                        && !(linkedMove && sourceParent == destParent && e.Name == sourceLeaf)))
                {
                    // An explicit overwrite targets only the exact existing
                    // verified file; aliases, directories and NOREPLACE are denied.
                    if (directory || !replace || _replaceFile is null || !_files.TryGetValue(dest, out replacement))
                        throw new E2eeFileExistsException();
                }
                // libfuse emulates unlink-on-open by renaming to a private
                // .fuse_hidden temporary name. This must not become a signed
                // user-visible namespace mutation through the open-move lane
                // while our unlink-on-open lifecycle is deliberately fenced.
                bool fuseHidden = Options.Platform == E2eeFusePlatform.LinuxFuse3
                    && destLeaf.StartsWith(".fuse_hidden", StringComparison.Ordinal);
                if (!directory && (fuseHidden
                    ? HasConflictingNamespaceHandle(source, dest)
                    : HasConflictingFileMoveHandle(source, dest, replacement is not null)))
                    throw new E2eeConflictException("Close the conflicting file handle before renaming.");
            }
            if (directory)
            {
                await _moveDirectory!(source, dest, ct);
                lock (_stateGate)
                {
                    _children[sourceParent].Remove((sourceLeaf, true));
                    _children[destParent].Add((destLeaf, true));
                    var lists = subtreeDirs.Select(k => (Path: Remap(k), Children: _children[k])).ToArray();
                    var files = subtreeFiles.Select(k => _files[k] with { Path = Remap(k) }).ToArray();
                    foreach (var k in subtreeDirs) _children.Remove(k);
                    foreach (var k in subtreeFiles) { _files.Remove(k); _seen.Remove(k); }
                    foreach (var item in lists) _children.Add(item.Path, item.Children);
                    foreach (var item in files) _files.Add(item.Path, item);
                }
            }
            else
            {
                if (replacement is not null) await _replaceFile!(binding!, replacement, ct);
                else if (_moveFile is not null) await _moveFile(binding!, dest, ct);
                else await _renameRoot!(binding!, dest, ct);
                lock (_stateGate)
                {
                    _files.Remove(source);
                    if (replacement is not null)
                    {
                        _files.Remove(dest);
                        _seen.Remove(dest);
                        _children[destParent].Remove((destLeaf, false));
                    }
                    _files.Add(dest, binding! with { Path = dest });
                    // The signed move is acknowledged before changing either
                    // the path binding or a live writer. It remains the same
                    // immutable file identity and pinned generation.
                    foreach (var active in _handles.Values.Where(h => IsMovableSourceWriter(h, source)).ToArray())
                        _handles[active.Id] = active with { Path = dest };
                    _seen.Remove(source);
                    _children[sourceParent].Remove((sourceLeaf, false));
                    _children[destParent].Add((destLeaf, false));
                }
            }
        }
        finally { ExitLifecycle(); }
    }

    // libfuse can request path-based attributes after ftruncate even for
    // an open descriptor. Expose the corresponding local private random handle's
    // current logical size to this mount, without replacing the signed
    // catalog state or advancing the generation before confirmed fsync.
    // Release discards the overlay; path stat then returns the verified size.
    private long VisibleLocalLength(string path)
    {
        var active = _handles.Values.SingleOrDefault(h => h.Random is not null && string.Equals(h.Path, path, StringComparison.Ordinal));
        // An initial random handle has reserved this exact local name but
        // is deliberately absent from the signed catalog until publication.
        // Some kernels resolve fstat via a path-only getattr; expose only
        // its volatile size here, never a new signed binding or list entry.
        if (!_files.ContainsKey(path) && active is { NewIdentity: not null, Random: { } initial })
            return initial.Length;
        var committed = Resolve(path);
        return active?.Random is { } random ? random.Length : committed.Length;
    }

    private VerifiedState Resolve(string path)
    {
        lock (_stateGate)
        {
            if (!_files.TryGetValue(path, out var entry)) throw new FileNotFoundException();
            var state = _getVerifiedState(entry) ?? throw new FileNotFoundException();
            if (state.Scope?.File != entry.MinimumScope.File
                || state.Scope.ContentGeneration < entry.MinimumScope.ContentGeneration
                || state.Length < 0 || _openRead is null && state.Length > V8FuseOwnerWriteBinding.MaxPlaintextBytes)
                throw new InvalidDataException("The independently verified file no longer matches the name binding.");
            if (_seen.TryGetValue(path, out var prior)
                && (state.Scope.ContentGeneration < prior.Scope.ContentGeneration
                    || state.Scope == prior.Scope && state.Length != prior.Length))
                throw new E2eeConflictException("The known V8 file generation has changed inconsistently.");
            _seen[path] = state;
            return state;
        }
    }

    private OpenHandle Get(ulong handle)
    {
        _loginLifetime.ThrowIfCancellationRequested();
        return _handles.TryGetValue(handle, out var selected) ? selected : throw new IOException("Unknown fixture handle.");
    }
    private V8FuseWriteCoordinator RequireWrite(ulong handle)
        => Get(handle) is { Write: true, Writer: { } writer } ? writer : throw new UnauthorizedAccessException();

    private static string Validate(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (path.Length == 0 || path == "/") return "";
        string relative = path[0] == '/' ? path[1..] : path;
        if (relative.Length > MaxPathBytes || StrictUtf8.GetByteCount(relative) > MaxPathBytes
            || !relative.IsNormalized(NormalizationForm.FormC))
            throw new ArgumentException("The V8 path must already be bounded canonical UTF-8.");
        string[] parts = relative.Split('/');
        if (parts.Length > MaxDepth) throw new ArgumentException("The V8 path has too many components.");
        foreach (string part in parts)
        {
            if (part is "." or ".." || string.IsNullOrWhiteSpace(part)
                || part.EndsWith('.') || part.EndsWith(' ') || StrictUtf8.GetByteCount(part) > 255
                || part.Any(char.IsControl) || part.IndexOfAny(['\\', ':', '<', '>', '|', '"', '?', '*']) >= 0)
                throw new ArgumentException("Invalid portable V8 path component.");
            string stem = part.Split('.')[0];
            if (stem.Equals("CON", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("PRN", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("AUX", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("NUL", StringComparison.OrdinalIgnoreCase)
                || (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase)
                    || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) && char.IsDigit(stem[3])))
                throw new ArgumentException("Reserved portable V8 path component.");
        }
        return relative;
    }

    private static E2eeFuseStat Stat(string name, bool directory, long length)
        => new("/" + name, directory, length, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch,
            directory ? 0x41C0u : 0x8180u);

    private sealed record OpenHandle(ulong Id, string Path, bool Write, V8FuseWriteCoordinator? Writer,
        V8FileDekContext? NewIdentity, V8PinnedFileReader? ReadOnly = null, V8FuseKnownLengthWriteSession? Sequential = null, IV8FuseRandomWriteHandle? Random = null, bool Append = false, bool PeerReadable = false);
}
