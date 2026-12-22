using System.Text;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>A bounded private mount adapter for an already authenticated path map.
/// Supplying this map is a fixture responsibility: server list hints do not authorize it.
/// The projection never persists names or invents a path binding on create/rename.</summary>
internal sealed class V8FuseNamedProjection : ILinuxFuseBackend, IAsyncDisposable
{
    internal sealed record Binding(string Path, V8PinnedReadScope MinimumScope);
    internal sealed record VerifiedState(V8PinnedReadScope Scope, long Length);
    private const int MaxFiles = 64;
    private const int MaxPathBytes = 1024;
    private const int MaxDepth = 16;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly Dictionary<string, Binding> _files = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<(string Name, bool Directory)>> _children = new(StringComparer.Ordinal);
    private readonly Dictionary<string, VerifiedState> _seen = new(StringComparer.Ordinal);
    private readonly object _stateGate = new();
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly Func<Binding, VerifiedState?> _getVerifiedState;
    private readonly CancellationToken _loginLifetime;
    private readonly Func<VerifiedState, CancellationToken, Task<V8FuseWriteCoordinator>> _open;
    private volatile OpenHandle? _active;
    private ulong _next;
    private bool _disposed;

    internal V8FuseNamedProjection(string privateMountPoint, bool explicitIsolatedDirectIo,
        IReadOnlyList<Binding> independentlyAuthenticatedNames, Func<Binding, VerifiedState?> getVerifiedState,
        Func<VerifiedState, CancellationToken, Task<V8FuseWriteCoordinator>> open,
        CancellationToken loginLifetime = default)
    {
        if (!explicitIsolatedDirectIo || !OperatingSystem.IsLinux() || !Path.IsPathFullyQualified(privateMountPoint))
            throw new NotSupportedException("Named V8 projection is limited to an expressly private Linux fixture.");
        ArgumentNullException.ThrowIfNull(independentlyAuthenticatedNames);
        _loginLifetime = loginLifetime;
        _getVerifiedState = getVerifiedState ?? throw new ArgumentNullException(nameof(getVerifiedState));
        _open = open ?? throw new ArgumentNullException(nameof(open));
        if (independentlyAuthenticatedNames.Count is < 1 or > MaxFiles)
            throw new ArgumentException("The fixture name map exceeds its bounded size.");
        var aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var ids = new HashSet<Guid>();
        Guid? deployment = null, volume = null;
        _children[""] = [];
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
        Options = new() { MountPoint = privateMountPoint, CommitOnRelease = false };
    }

    public E2eeFuseMountOptions Options { get; }
    internal bool HasActiveHandle => _active is not null;

    public Task<E2eeFuseStat> GetAttrAsync(string path, CancellationToken ct = default)
    {
        _loginLifetime.ThrowIfCancellationRequested();
        ct.ThrowIfCancellationRequested();
        string name = Validate(path);
        return Task.FromResult(_children.ContainsKey(name)
            ? Stat(name, true, 0) : Stat(name, false, Resolve(name).Length));
    }

    public E2eeFuseStat GetOpenFileAttr(ulong handle)
    {
        var active = Get(handle);
        return Stat(active.Path, false, active.File.GetLengthAsync().GetAwaiter().GetResult());
    }

    public Task<IReadOnlyList<E2eeFuseDirectoryEntry>> ReadDirAsync(string path, CancellationToken ct = default)
    {
        _loginLifetime.ThrowIfCancellationRequested();
        string parent = Validate(path);
        if (!_children.TryGetValue(parent, out var entries)) throw new DirectoryNotFoundException();
        var result = new List<E2eeFuseDirectoryEntry>(entries.Count);
        foreach (var entry in entries.OrderBy(e => e.Name, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            string full = parent.Length == 0 ? entry.Name : parent + "/" + entry.Name;
            result.Add(new(entry.Name, entry.Directory, entry.Directory ? 0 : Resolve(full).Length,
                DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
        }
        return Task.FromResult<IReadOnlyList<E2eeFuseDirectoryEntry>>(result.AsReadOnly());
    }

    public async Task<ulong> OpenAsync(string path, bool write, bool create, bool truncate,
        CancellationToken ct = default, bool exclusive = false)
    {
        await _lifecycle.WaitAsync(ct);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _loginLifetime.ThrowIfCancellationRequested();
            string name = Validate(path);
            if (_children.ContainsKey(name)) throw new E2eePathIsDirectoryException();
            if (!_files.ContainsKey(name) && create)
                throw new NotSupportedException("Publishing new names requires an authenticated atomic namespace.");
            if (create && exclusive) throw new E2eeFileExistsException();
            if (truncate && !write) throw new UnauthorizedAccessException();
            if (_active is not null) throw new E2eeConflictException("This bounded fixture admits one open file at a time.");
            var verified = Resolve(name);
            var opened = await _open(verified, ct);
            try
            {
                if (truncate) await opened.SetLengthAsync(0, ct);
                ct.ThrowIfCancellationRequested();
                return (_active = new(++_next, name, write, opened)).Id;
            }
            catch { await opened.DisposeAsync(); throw; }
        }
        finally { _lifecycle.Release(); }
    }

    public Task<int> ReadAsync(ulong handle, Memory<byte> buffer, long offset, CancellationToken ct = default)
        => Get(handle).File.ReadAsync(buffer, offset, ct);
    public Task WriteAsync(ulong handle, ReadOnlyMemory<byte> buffer, long offset, CancellationToken ct = default)
        => RequireWrite(handle).WriteAsync(buffer, offset, ct);
    public Task TruncateAsync(ulong handle, long length, CancellationToken ct = default)
        => RequireWrite(handle).SetLengthAsync(length, ct);
    public Task FsyncAsync(ulong handle, CancellationToken ct = default) => FlushAsync(handle, ct);

    public async Task FlushAsync(ulong handle, CancellationToken ct = default)
    {
        var active = Get(handle);
        if (active.Write) await active.File.FlushAsync(ct);
    }

    public async Task ReleaseAsync(ulong handle)
    {
        await _lifecycle.WaitAsync();
        try
        {
            if (_active is not { } value || value.Id != handle) return;
            _active = null;
            await value.File.DisposeAsync();
        }
        finally { _lifecycle.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        await _lifecycle.WaitAsync();
        try
        {
            _disposed = true;
            if (_active is not { } value) return;
            _active = null;
            await value.File.DisposeAsync();
        }
        finally { _lifecycle.Release(); }
    }

    public Task MkdirAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task RmdirAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task UnlinkAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
    public Task RenameAsync(string sourcePath, string destinationPath, bool replace, CancellationToken ct = default)
        => throw new NotSupportedException();

    private VerifiedState Resolve(string path)
    {
        if (!_files.TryGetValue(path, out var entry)) throw new FileNotFoundException();
        var state = _getVerifiedState(entry) ?? throw new FileNotFoundException();
        lock (_stateGate)
        {
            if (state.Scope?.File != entry.MinimumScope.File
                || state.Scope.ContentGeneration < entry.MinimumScope.ContentGeneration
                || state.Length is < 0 or > V8FuseOwnerWriteBinding.MaxPlaintextBytes)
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
        return _active is { } selected && selected.Id == handle ? selected : throw new IOException("Unknown fixture handle.");
    }
    private V8FuseWriteCoordinator RequireWrite(ulong handle)
        => Get(handle) is { Write: true } selected ? selected.File : throw new UnauthorizedAccessException();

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

    private sealed record OpenHandle(ulong Id, string Path, bool Write, V8FuseWriteCoordinator File);
}
