using System.Collections.Immutable;
using System.IO.Enumeration;
using System.Security.AccessControl;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using DokanNet;
using DokanFileAccess = DokanNet.FileAccess;

namespace CistaNAS.Client;

// Private managed callback fixture. No Dokan driver/bootstrap/product mount wiring.
internal sealed class V8DokanVerifiedReadOnly : IDokanOperations, IDisposable
{
    private const int MaxEntries = 256, MaxHandles = 32, MaxRead = 1024 * 1024, ReadSlice = V8PinnedFileReader.MaxReadBytes;
    private sealed record Node(string Name, V8VerifiedNamespaceEntry? Verified, long Length);
    private sealed class Handle(V8DokanVerifiedReadOnly owner, Node node, V8PinnedFileReader? reader)
    {
        internal readonly object Sync = new();
        internal readonly V8DokanVerifiedReadOnly Owner = owner;
        internal readonly Node Node = node;
        internal V8PinnedFileReader? Reader = reader;
    }

    private ImmutableDictionary<string, Node> _nodes;
    private readonly Func<V8VerifiedNamespaceEntry, CancellationToken, Task<V8PinnedFileReader>> _open;
    private readonly HashSet<Handle> _handles = [];
    private readonly object _gate = new();
    private readonly CancellationToken _login;
    private readonly CancellationTokenRegistration _logout;
    private bool _closed;
    private int _opening;

    private V8DokanVerifiedReadOnly(Dictionary<string, Node> nodes,
        Func<V8VerifiedNamespaceEntry, CancellationToken, Task<V8PinnedFileReader>> open, CancellationToken login)
    {
        _nodes = nodes.ToImmutableDictionary(StringComparer.OrdinalIgnoreCase);
        _open = open;
        _login = login;
        _logout = login.Register(CloseAll);
    }

    internal static async Task<V8DokanVerifiedReadOnly> OpenVerifiedAsync(V8VerifiedNamespace snapshot,
        Func<V8VerifiedNamespaceEntry, CancellationToken, Task<V8PinnedFileReader>> open,
        CancellationToken login, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(open);
        if (!login.CanBeCanceled || snapshot.Entries.Take(MaxEntries + 1).Count() > MaxEntries)
            throw new ArgumentException("A bounded verified namespace and live login are required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(login, ct);
        var nodes = new Dictionary<string, Node>(StringComparer.OrdinalIgnoreCase) { [""] = new("", null, 0) };
        foreach (var item in snapshot.Entries)
        {
            linked.Token.ThrowIfCancellationRequested();
            string[] parts = item.RelativePath.Split('/');
            if (parts.Any(p => !SafeName(p))) throw new InvalidDataException("Unsupported Windows file name.");
            string path = string.Join('\\', parts);
            long length = 0;
            if (item.FileScope is { } pinned)
            {
                using var reader = await open(item, linked.Token).ConfigureAwait(false);
                if (reader.Scope != pinned) throw new InvalidDataException("The verified file changed.");
                length = reader.Length;
            }
            if (!nodes.TryAdd(path, new(parts[^1], item, length)))
                throw new InvalidDataException("Windows path comparison is ambiguous.");
        }
        foreach (string path in nodes.Keys.Where(k => k.Length != 0))
            if (!nodes.TryGetValue(Parent(path), out var parent) || parent.Verified?.FileScope is not null)
                throw new InvalidDataException("The authenticated parent directory is unavailable.");
        linked.Token.ThrowIfCancellationRequested();
        return new(nodes, open, login);
    }

    private static string Parent(string s) => s.LastIndexOf('\\') is int i && i >= 0 ? s[..i] : "";
    private static bool SafeName(string n)
    {
        if (n.Length is < 1 or > 255 || n[^1] is ' ' or '.' || n.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            return false;
        string stem = n.Split('.')[0].TrimEnd().ToUpperInvariant();
        return stem is not ("CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$")
            && !(stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal)
                || stem.StartsWith("LPT", StringComparison.Ordinal)) && "0123456789¹²³".Contains(stem[3]));
    }
    private static bool TryPath(string s, out string path)
    {
        path = s.Length > 0 ? s[1..] : "";
        return s.StartsWith('\\') && (path.Length == 0 || path.Split('\\').All(SafeName));
    }

    private bool Ready { get { lock (_gate) return !_closed && !_login.IsCancellationRequested; } }
    private static bool Directory(Node node) => node.Verified?.FileScope is null;
    private static FileInformation Info(Node node) => new()
    {
        FileName = node.Name, Attributes = FileAttributes.ReadOnly | (Directory(node) ? FileAttributes.Directory : 0),
        Length = node.Length
    };

    public NtStatus CreateFile(string fileName, DokanFileAccess access, FileShare share,
        FileMode mode, FileOptions options, FileAttributes attributes, IDokanFileInfo info)
    {
        if (!Ready) return DokanResult.NotReady;
        const DokanFileAccess mutation = DokanFileAccess.GenericAll | DokanFileAccess.GenericWrite |
            DokanFileAccess.WriteData | DokanFileAccess.AppendData | DokanFileAccess.Delete |
            DokanFileAccess.DeleteChild | (DokanFileAccess)0x000C0110;
        if (mode != FileMode.Open || (access & mutation) != 0 || options.HasFlag(FileOptions.DeleteOnClose))
            return DokanResult.AccessDenied;
        if (info.Context is not null || !TryPath(fileName, out string path)) return DokanResult.InvalidParameter;
        if (!_nodes.TryGetValue(path, out var node)) return DokanResult.FileNotFound;
        if (info.IsDirectory && !Directory(node)) return DokanResult.AccessDenied;
        V8PinnedFileReader? reader = null;
        lock (_gate)
        {
            if (_closed || _login.IsCancellationRequested) return DokanResult.NotReady;
            if (_opening + _handles.Count >= MaxHandles) return DokanResult.AccessDenied;
            _opening++;
        }
        try
        {
            if (node.Verified?.FileScope is { } pinned)
            {
                reader = Task.Run(() => _open(node.Verified, _login), _login).GetAwaiter().GetResult();
                if (reader.Scope != pinned || reader.Length != node.Length) return DokanResult.Unsuccessful;
            }
            lock (_gate)
            {
                if (_closed || _login.IsCancellationRequested) return DokanResult.NotReady;
                var handle = new Handle(this, node, reader);
                _handles.Add(handle); reader = null;
                info.IsDirectory = Directory(node); info.Context = handle;
            }
            return DokanResult.Success;
        }
        catch (OperationCanceledException) { return DokanResult.NotReady; }
        catch (Exception e) when (e is IOException or HttpRequestException or ArgumentException or InvalidOperationException or CryptographicException)
        { return DokanResult.Unsuccessful; }
        finally
        {
            reader?.Dispose();
            lock (_gate) _opening--;
        }
    }

    public NtStatus ReadFile(string fileName, byte[] buffer, out int bytesRead, long offset, IDokanFileInfo info)
    {
        bytesRead = 0;
        if (!Ready) return DokanResult.NotReady;
        if (offset < 0 || buffer.Length > MaxRead) return DokanResult.InvalidParameter;
        if (info.Context is not Handle h || h.Owner != this || !TryPath(fileName, out var path)
            || !_nodes.TryGetValue(path, out var node) || !ReferenceEquals(node, h.Node))
            return DokanResult.InvalidHandle;
        lock (h.Sync)
        {
            if (h.Reader is not { } reader) return DokanResult.InvalidHandle;
            int requested = (int)Math.Min(buffer.Length, Math.Max(0, reader.Length - offset));
            try
            {
                int total = 0;
                while (total < requested)
                {
                    var chunkOffset = offset + total;
                    var chunk = buffer.AsMemory(total, Math.Min(ReadSlice, requested - total));
                    int read = Task.Run(async () => await reader.ReadAsync(chunkOffset, chunk, _login), _login).GetAwaiter().GetResult();
                    if (read != chunk.Length) throw new IOException("Incomplete authenticated file read.");
                    total += read;
                }
                _login.ThrowIfCancellationRequested();
                bytesRead = total;
                return DokanResult.Success;
            }
            catch (OperationCanceledException)
            { CryptographicOperations.ZeroMemory(buffer); return DokanResult.NotReady; }
            catch (Exception e) when (e is IOException or HttpRequestException or InvalidOperationException or CryptographicException)
            { CryptographicOperations.ZeroMemory(buffer); return DokanResult.Unsuccessful; }
        }
    }

    public void Cleanup(string fileName, IDokanFileInfo info)
    {
        if (info.Context is not Handle h || h.Owner != this) return;
        info.Context = null;
        lock (_gate) _handles.Remove(h);
        Close(h);
    }
    public void CloseFile(string fileName, IDokanFileInfo info) => Cleanup(fileName, info);
    private static void Close(Handle h)
    {
        lock (h.Sync) { h.Reader?.Dispose(); h.Reader = null; }
    }
    private void CloseAll()
    {
        Handle[] handles;
        lock (_gate) { _closed = true; handles = _handles.ToArray(); _handles.Clear(); }
        foreach (var handle in handles) Close(handle);
        Interlocked.Exchange(ref _nodes, ImmutableDictionary<string, Node>.Empty);
    }
    public void Dispose() { CloseAll(); _logout.Dispose(); }
    public NtStatus GetFileInformation(string fileName, out FileInformation fileInfo, IDokanFileInfo info)
    {
        fileInfo = default;
        if (!Ready) return DokanResult.NotReady;
        if (!TryPath(fileName, out var path) || !_nodes.TryGetValue(path, out var node)) return DokanResult.FileNotFound;
        fileInfo = Info(node);
        return DokanResult.Success;
    }
    public NtStatus FindFiles(string fileName, out IList<FileInformation> files, IDokanFileInfo info)
        => FindFilesWithPattern(fileName, "*", out files, info);
    public NtStatus FindFilesWithPattern(string fileName, string searchPattern, out IList<FileInformation> files, IDokanFileInfo info)
    {
        files = [];
        if (!Ready) return DokanResult.NotReady;
        if (!TryPath(fileName, out var path) || !_nodes.TryGetValue(path, out var node) || !Directory(node))
            return DokanResult.PathNotFound;
        files = _nodes.Where(e => e.Key.Length > 0 && Parent(e.Key).Equals(path, StringComparison.OrdinalIgnoreCase)
              && FileSystemName.MatchesWin32Expression(searchPattern, e.Value.Name, ignoreCase: true))
            .Select(e => Info(e.Value)).ToList();
        if (!Ready) { files = []; return DokanResult.NotReady; }
        return DokanResult.Success;
    }
    public NtStatus WriteFile(string n, byte[] b, out int w, long o, IDokanFileInfo i) { w = 0; return DokanResult.AccessDenied; }
    public NtStatus FlushFileBuffers(string n, IDokanFileInfo i) => DokanResult.AccessDenied;
    public NtStatus DeleteFile(string n, IDokanFileInfo i) => DokanResult.AccessDenied;
    public NtStatus DeleteDirectory(string n, IDokanFileInfo i) => DokanResult.AccessDenied;
    public NtStatus MoveFile(string n, string n2, bool r, IDokanFileInfo i) => DokanResult.AccessDenied;
    public NtStatus SetEndOfFile(string n, long len, IDokanFileInfo i) => DokanResult.AccessDenied;
    public NtStatus SetAllocationSize(string n, long len, IDokanFileInfo i) => DokanResult.AccessDenied;
    public NtStatus SetFileAttributes(string n, FileAttributes a, IDokanFileInfo i) => DokanResult.AccessDenied;
    public NtStatus SetFileTime(string n, DateTime? c, DateTime? a, DateTime? w, IDokanFileInfo i) => DokanResult.AccessDenied;
    public NtStatus GetFileSecurity(string n, out FileSystemSecurity? s, AccessControlSections a, IDokanFileInfo i)
    { s = null; return DokanResult.AccessDenied; }
    public NtStatus SetFileSecurity(string n, FileSystemSecurity s, AccessControlSections a, IDokanFileInfo i)
        => DokanResult.AccessDenied;
    public NtStatus FindStreams(string n, out IList<FileInformation> s, IDokanFileInfo i)
    { s = []; return DokanResult.NotImplemented; }
    public NtStatus LockFile(string n, long o, long l, IDokanFileInfo i) => DokanResult.NotImplemented;
    public NtStatus UnlockFile(string n, long o, long l, IDokanFileInfo i) => DokanResult.NotImplemented;
    public NtStatus GetDiskFreeSpace(out long f, out long t, out long free, IDokanFileInfo i)
    { f = t = free = 0; return DokanResult.Success; }
    public NtStatus GetVolumeInformation(out string n, out FileSystemFeatures f, out string fs, out uint m, IDokanFileInfo i)
    { n = "CistaNAS V8 (read-only)"; f = FileSystemFeatures.CasePreservedNames; fs = "CistaNAS"; m = 255; return DokanResult.Success; }
    public NtStatus Mounted(string n, IDokanFileInfo i) => Ready ? DokanResult.Success : DokanResult.NotReady;
    public NtStatus Unmounted(IDokanFileInfo i) { Dispose(); return DokanResult.Success; }
}
