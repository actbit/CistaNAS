using System.Security.AccessControl;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;
using DokanNet;
using DokanFileAccess = DokanNet.FileAccess;

namespace CistaNAS.Client;

/// <summary>Explicit verified V8 owner callback bridge. No native drive is started here.
/// All file data and signed namespace authority belong to the shared projection.
/// A void Cleanup failure is latched for the mount UI; explicit Flush reports errors.</summary>
internal sealed class V8DokanWritableFileSystem : IDokanOperations, IDisposable
{
    private const DokanFileAccess ReadAccess = DokanFileAccess.ReadData | DokanFileAccess.GenericRead | DokanFileAccess.GenericAll;
    private const DokanFileAccess WriteAccess = DokanFileAccess.WriteData | DokanFileAccess.AppendData | DokanFileAccess.GenericWrite | DokanFileAccess.GenericAll;
    private const DokanFileAccess DeleteAccess = DokanFileAccess.Delete | DokanFileAccess.GenericAll;
    private static readonly char[] InvalidName = ['<', '>', ':', '"', '|', '?', '*', '\\', '/'];
    private readonly V8DokanProjectionSession session;
    private readonly V8FuseNamedProjection projection;
    private readonly CancellationToken lifetime;
    private readonly object gate = new();
    private readonly HashSet<Handle> handles = [];
    private int closed;
    private bool closeFailed;
    private bool detaching;
    private readonly TaskCompletionSource closeFailure = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private sealed class Handle(string path, bool directory, bool read, bool write, bool delete, FileShare share)
    {
        internal string Path = path;
        internal readonly bool Directory = directory, Read = read, Write = write, Delete = delete;
        internal readonly FileShare Share = share;
        internal ulong? Id;
        internal bool Failed, DeleteApproved;
    }

    internal V8DokanWritableFileSystem(V8DokanProjectionSession session)
    {
        this.session = session ?? throw new ArgumentNullException(nameof(session));
        projection = session.Projection;
        lifetime = session.Lifetime;
        try
        {
            if (projection.Options is not { Platform: E2eeFusePlatform.WindowsDokan, ReadOnly: false })
                throw new ArgumentException("A verified writable Windows projection is required.");
            ValidateTree("");
        }
        catch
        {
            session.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    // Caller must surface this in user-visible mount status, before enabling the adapter.
    internal bool HasCloseFailure { get { lock (gate) return closeFailed; } }
    internal Task CloseFailure => closeFailure.Task;
    internal CancellationToken Lifetime => lifetime;
    private void MarkCloseFailed()
    {
        closeFailed = true;
        closeFailure.TrySetResult();
    }
    // User-requested unmount does not silently discard a live writer or
    // a pending delete. Once accepted, prevent new opens before native detach.
    internal bool TryBeginDetach()
    {
        lock (gate)
        {
            if (handles.Count != 0) return false;
            detaching = true;
            return true;
        }
    }
    internal void ResumeAfterRejectedDetach()
    {
        lock (gate)
            if (closed == 0 && !nativeDetached.Task.IsCompleted) detaching = false;
    }
    private static string Normalize(string name)
    {
        string path = name.Replace('\\', '/').Trim('/');
        if (path.Length == 0) return "";
        if (path.Length > 1024) throw new ArgumentException("Windows path is too long.");
        foreach (string part in path.Split('/'))
        {
            if (part.Length is < 1 or > 255 || part.EndsWith('.') || part.EndsWith(' ')
                || part.IndexOfAny(InvalidName) >= 0 || part.Any(char.IsControl))
                throw new ArgumentException("Unsupported Windows filename.");
            string stem = part.Split('.', 2)[0].ToUpperInvariant();
            if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
                || stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
                    && stem[3] is (>= '1' and <= '9') or '¹' or '²' or '³')
                throw new ArgumentException("Reserved Windows filename.");
        }
        return path;
    }
    private T Await<T>(Task<T> task) => task.GetAwaiter().GetResult();
    private void Await(Task task) => task.GetAwaiter().GetResult();
    private static string Join(string parent, string leaf) => parent.Length == 0 ? leaf : parent + "/" + leaf;
    private static string Leaf(string path) => path[(path.LastIndexOf('/') + 1)..];
    private static string Parent(string path) => path.LastIndexOf('/') is int i && i >= 0 ? path[..i] : "";
    private static bool Same(string left, string right) => StringComparer.OrdinalIgnoreCase.Equals(left, right);
    private static bool Below(string path, string root) => Same(path, root) || path.StartsWith(root + "/", StringComparison.OrdinalIgnoreCase);
    private IReadOnlyList<E2eeFuseDirectoryEntry> Children(string path) => Await(projection.ReadDirAsync(path, lifetime));
    private void ValidateTree(string parent)
    {
        var entries = Children(parent);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in entries)
        {
            string path = Join(parent, entry.Name);
            if (Normalize(path) != path || !names.Add(entry.Name)) throw new InvalidDataException("Unsupported Windows V8 namespace.");
            if (entry.IsDirectory) ValidateTree(path);
        }
    }
    private (string Path, E2eeFuseDirectoryEntry? Entry) Resolve(string name)
    {
        string input = Normalize(name), parent = "";
        if (input.Length == 0) return ("", new("", true, 0, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
        var parts = input.Split('/');
        for (int i = 0; i < parts.Length; i++)
        {
            var match = Children(parent).SingleOrDefault(e => Same(e.Name, parts[i]));
            if (i == parts.Length - 1) return (Join(parent, match?.Name ?? parts[i]), match);
            if (match is not { IsDirectory: true }) throw new DirectoryNotFoundException();
            parent = Join(parent, match.Name);
        }
        throw new InvalidOperationException();
    }
    private Handle Active(IDokanFileInfo info)
        => info.Context is Handle h && handles.Contains(h) ? h : throw new ObjectDisposedException("Dokan context");
    private static bool Allows(FileShare share, Handle h)
        => (!h.Read || share.HasFlag(FileShare.Read)) && (!h.Write || share.HasFlag(FileShare.Write)) && (!h.Delete || share.HasFlag(FileShare.Delete));
    // Hosted QA only: log callback outcomes and flags, never names/content.
    private static bool FolderQaTrace => Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
        && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted"
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_FOLDER_CREATE") == "1";
    private static NtStatus TraceStatus(string callback, NtStatus status, string detail = "")
    {
        if (FolderQaTrace) Console.WriteLine($"V8_RISK_DOKAN_FOLDER_CALLBACK {callback} STATUS={status} {detail}");
        return status;
    }
    private NtStatus Run(Func<NtStatus> action, [System.Runtime.CompilerServices.CallerMemberName] string callback = "")
    {
        lock (gate)
        {
            if (closed != 0 || lifetime.IsCancellationRequested || closeFailed || detaching) return TraceStatus(callback, DokanResult.NotReady);
            try
            {
                var status = action();
                return FolderQaTrace && status != DokanResult.Success ? TraceStatus(callback, status) : status;
            }
            catch (Exception error) { return TraceStatus(callback, Status(error), error.GetType().Name); }
        }
    }
    private static NtStatus Status(Exception error) => error switch
    {
        E2eeFileExistsException => DokanResult.FileExists,
        E2eeDirectoryNotEmptyException => NtStatus.DirectoryNotEmpty,
        E2eePathIsDirectoryException => DokanResult.AccessDenied,
        E2eeConflictException => DokanResult.SharingViolation,
        V8FuseWriteLimitException => NtStatus.DiskFull,
        FileNotFoundException => DokanResult.FileNotFound,
        DirectoryNotFoundException => DokanResult.PathNotFound,
        ArgumentException => DokanResult.InvalidParameter,
        UnauthorizedAccessException or NotSupportedException => DokanResult.AccessDenied,
        ObjectDisposedException or OperationCanceledException => DokanResult.NotReady,
        _ => DokanResult.InternalError
    };

    public NtStatus CreateFile(string fileName, DokanFileAccess access, FileShare share, FileMode mode,
        FileOptions options, FileAttributes attributes, IDokanFileInfo info) => TraceStatus("CreateFile", Run(() =>
    {
        if (info.Context is not null) return DokanResult.InvalidHandle;
        var (path, entry) = Resolve(fileName);
        bool exists = entry is not null, directory = entry?.IsDirectory ?? (info.IsDirectory || attributes.HasFlag(FileAttributes.Directory));
        bool read = (access & ReadAccess) != 0, write = (access & WriteAccess) != 0, delete = (access & DeleteAccess) != 0;
        bool append = mode == FileMode.Append || (access & DokanFileAccess.AppendData) != 0 && (access & (DokanFileAccess.WriteData | DokanFileAccess.GenericWrite | DokanFileAccess.GenericAll)) == 0;
        bool truncate = mode is FileMode.Create or FileMode.Truncate;
        bool canCreate = mode is FileMode.Create or FileMode.CreateNew or FileMode.OpenOrCreate or FileMode.Append;
        if (exists && mode == FileMode.CreateNew) return DokanResult.FileExists;
        if (!exists && !canCreate) return DokanResult.FileNotFound;
        if (exists && info.IsDirectory && !directory) return DokanResult.NotADirectory;
        if (directory && (append || mode == FileMode.Truncate || exists && mode == FileMode.Create)
            || !directory && (truncate || append || !exists) && !write
            // Native disposition-with-delete-on-close needs its own verified
            // callback semantics. Do not report success for an ignored deletion.
            || options.HasFlag(FileOptions.DeleteOnClose) || info.DeletePending)
            return DokanResult.AccessDenied;
        // The shared namespace currently requires every data handle to be closed
        // at an unlink boundary. Prevent a new data open from making an already
        // approved, status-less Cleanup deletion fail.
        if (handles.Any(x => x.DeleteApproved && (Below(path, x.Path) || !directory && (read || write || !exists))))
            return DokanResult.SharingViolation;
        var h = new Handle(path, directory, read, write, delete, share);
        foreach (var other in handles.Where(x => Same(x.Path, path)))
            if (other.DeleteApproved || !Allows(other.Share, h) || !Allows(share, other))
                return DokanResult.SharingViolation;
        if (directory)
        {
            if (!exists) Await(projection.MkdirAsync(path, lifetime));
            info.IsDirectory = true;
        }
        else if (!exists)
            h.Id = Await(projection.OpenCreatedAsync(path, truncate, exclusive: true, append, lifetime));
        else if (read || write)
            h.Id = Await(projection.OpenExistingAsync(path, write, writeOnly: !read, truncate, lifetime, append));
        // Delete/rename metadata-only handles do not pin unrelated file data.
        handles.Add(h);
        info.Context = h;
        return DokanResult.Success;
    }), FolderQaTrace ? $"DIR={info.IsDirectory} ATTR={attributes} ACCESS={access} SHARE={share} MODE={mode} OPT={options} DELETE_PENDING={info.DeletePending}" : "");
    public NtStatus ReadFile(string fileName, byte[] buffer, out int bytesRead, long offset, IDokanFileInfo info)
    {
        int count = 0;
        var status = Run(() =>
        {
            var h = Active(info);
            if (!h.Read || h.Id is not ulong id || offset < 0) return DokanResult.AccessDenied;
            // The authenticated pinned reader limits a single request; split
            // large Dokan buffers without allocating or caching another copy.
            while (count < buffer.Length)
            {
                int ask = Math.Min(CistaNAS.Shared.Crypto.V8.V8PinnedFileReader.MaxReadBytes, buffer.Length - count);
                int got = Await(projection.ReadAsync(id, buffer.AsMemory(count, ask), checked(offset + count), lifetime));
                if (got == 0) break;
                count += got;
            }
            return DokanResult.Success;
        });
        if (status != DokanResult.Success)
        {
            Array.Clear(buffer);
            count = 0;
        }
        bytesRead = count;
        return status;
    }
    // Reject demonstrably impossible whole-request geometry before entering
    // any mutation. A callback that actually starts and fails still poisons
    // the handle, so Cleanup cannot publish a partially applied request.
    private const long MaxRepresentableLength = CistaNAS.Shared.Crypto.V8.V8SequentialReplacementHttp.MaxSupportedPlainLength;
    private static NtStatus CheckLength(long length) => length < 0 ? DokanResult.InvalidParameter
        : length > MaxRepresentableLength ? NtStatus.DiskFull : DokanResult.Success;
    private NtStatus Mutate(IDokanFileInfo info, Action<Handle, ulong> work, Func<ulong, NtStatus>? preflight = null) => Run(() =>
    {
        var h = Active(info);
        if (!h.Write || h.Failed || h.Id is not ulong id) return DokanResult.AccessDenied;
        if (preflight is not null)
        {
            NtStatus status = preflight(id);
            if (status != DokanResult.Success) return status;
        }
        try { work(h, id); return DokanResult.Success; }
        catch { h.Failed = true; throw; }
    });
    public NtStatus WriteFile(string fileName, byte[] buffer, out int bytesWritten, long offset, IDokanFileInfo info)
    {
        long at = 0;
        var status = Mutate(info, (_, id) =>
        {
            // Dokan can provide larger buffers than the bounded shared page
            // writer. Slice without an additional plaintext copy or publication.
            // If any slice fails, Mutate marks the whole handle failed, so later
            // Cleanup cannot publish a partially applied callback.
            for (int written = 0; written < buffer.Length;)
            {
                int ask = Math.Min(V8FuseRandomWriteSession.PageBytes, buffer.Length - written);
                Await(projection.WriteAsync(id, buffer.AsMemory(written, ask), checked(at + written), lifetime));
                written += ask;
            }
        }, id =>
        {
            at = info.WriteToEndOfFile || offset == -1 ? projection.GetOpenFileAttr(id).Length : offset;
            if (at < 0) return DokanResult.InvalidParameter;
            if (at > MaxRepresentableLength || buffer.LongLength > MaxRepresentableLength - at)
                return NtStatus.DiskFull;
            return DokanResult.Success;
        });
        bytesWritten = status == DokanResult.Success ? buffer.Length : 0;
        return status;
    }
    public NtStatus FlushFileBuffers(string fileName, IDokanFileInfo info) => Run(() =>
    {
        var h = Active(info);
        if (h.Failed) return DokanResult.InternalError;
        if (!h.Write || h.Id is not ulong id) return DokanResult.Success;
        try { Await(projection.FsyncAsync(id, lifetime)); return DokanResult.Success; }
        catch { h.Failed = true; throw; }
    });
    public NtStatus SetEndOfFile(string fileName, long length, IDokanFileInfo info)
        => Mutate(info, (_, id) => Await(projection.TruncateAsync(id, length, lifetime)), _ => CheckLength(length));
    public NtStatus SetAllocationSize(string fileName, long length, IDokanFileInfo info)
        => Mutate(info, (_, id) =>
        {
            if (length < projection.GetOpenFileAttr(id).Length) Await(projection.TruncateAsync(id, length, lifetime));
        }, _ => CheckLength(length));

    private static FileInformation Information(string path, bool directory, long length, DateTimeOffset created, DateTimeOffset modified)
        => new() { FileName = Leaf(path), Attributes = directory ? FileAttributes.Directory : FileAttributes.Normal,
            Length = length, CreationTime = created.UtcDateTime, LastWriteTime = modified.UtcDateTime, LastAccessTime = modified.UtcDateTime };
    public NtStatus GetFileInformation(string fileName, out FileInformation fileInfo, IDokanFileInfo info)
    {
        FileInformation found = default;
        var status = Run(() =>
        {
            if (info.Context is Handle h && handles.Contains(h) && h.Id is ulong id)
            {
                var stat = projection.GetOpenFileAttr(id);
                found = Information(h.Path, false, stat.Length, stat.CreatedAt, stat.ModifiedAt);
                return DokanResult.Success;
            }
            var (path, entry) = Resolve(fileName);
            if (entry is null) return DokanResult.FileNotFound;
            found = Information(path, entry.IsDirectory, entry.Length, entry.CreatedAt, entry.ModifiedAt);
            return DokanResult.Success;
        });
        fileInfo = found;
        return status;
    }
    public NtStatus FindFiles(string fileName, out IList<FileInformation> files, IDokanFileInfo info)
    {
        IList<FileInformation> found = [];
        var status = Run(() =>
        {
            var (path, entry) = Resolve(fileName);
            if (entry?.IsDirectory != true) return DokanResult.PathNotFound;
            found = Children(path).Select(e => Information(e.Name, e.IsDirectory, e.Length, e.CreatedAt, e.ModifiedAt)).ToArray();
            return DokanResult.Success;
        });
        files = found;
        return status;
    }
    public NtStatus FindFilesWithPattern(string fileName, string searchPattern, out IList<FileInformation> files, IDokanFileInfo info)
    { files = []; return DokanResult.NotImplemented; }

    private NtStatus ApproveDelete(IDokanFileInfo info, bool directory) => Run(() =>
    {
        var h = Active(info);
        if (!h.Delete || h.Directory != directory || h.Path.Length == 0 || h.Failed || h.Id is not null
            || handles.Any(x => x != h && Below(x.Path, h.Path)) || projection.HasConflictingNamespaceHandle(h.Path))
            return DokanResult.SharingViolation;
        if (directory && Children(h.Path).Count != 0) return NtStatus.DirectoryNotEmpty;
        h.DeleteApproved = true; // Windows can revoke DeletePending before Cleanup.
        return DokanResult.Success;
    });
    public NtStatus DeleteFile(string fileName, IDokanFileInfo info) => ApproveDelete(info, false);
    public NtStatus DeleteDirectory(string fileName, IDokanFileInfo info) => TraceStatus("DeleteDirectory", ApproveDelete(info, true));
    public NtStatus MoveFile(string oldName, string newName, bool replace, IDokanFileInfo info) => TraceStatus("MoveFile", Run(() =>
    {
        var h = Active(info);
        if (!h.Delete || h.Id is not null || h.DeleteApproved || h.Path.Length == 0)
            return DokanResult.SharingViolation;
        if (!Same(Normalize(oldName), h.Path)) return DokanResult.InvalidHandle;
        var (dest, existing) = Resolve(newName);
        if (dest.Length == 0) return DokanResult.AccessDenied;
        if (Same(dest, h.Path)) dest = Join(Parent(dest), Leaf(Normalize(newName))); // case-only rename
        else if (existing is not null && !replace) return DokanResult.FileExists;
        string source = h.Path;
        bool replacement = existing is not null && !Same(dest, source);
        bool moveOpenSource = !h.Directory && !replacement;
        bool Movable(Handle other) => moveOpenSource && other.Id is not null && other.Write
            && !other.DeleteApproved && Same(other.Path, source) && other.Share.HasFlag(FileShare.Delete);
        if ((moveOpenSource ? projection.HasConflictingFileMoveHandle(source, dest, false)
                : projection.HasConflictingNamespaceHandle(source, dest))
            || handles.Any(x => x != h && !Movable(x) && (Below(x.Path, source) || Below(x.Path, dest)
            || x.DeleteApproved && (Below(source, x.Path) || Below(dest, x.Path)))))
            return DokanResult.SharingViolation;
        Await(projection.RenameAsync(source, dest, replace, lifetime));
        foreach (var other in handles.Where(Movable)) other.Path = dest;
        h.Path = dest;
        return DokanResult.Success;
    }), FolderQaTrace ? $"DIR={info.IsDirectory} REPLACE={replace}" : "");

    public void Cleanup(string fileName, IDokanFileInfo info)
    {
        lock (gate)
        {
            if (info.Context is not Handle h || !handles.Remove(h)) return;
            info.Context = null;
            try
            {
                if (closed == 0 && !lifetime.IsCancellationRequested && !closeFailed && !h.Failed)
                {
                    if (h.Write && h.Id is ulong id) Await(projection.FlushAsync(id, lifetime));
                    if (info.DeletePending && h.DeleteApproved)
                    {
                        if (projection.HasConflictingNamespaceHandle(h.Path) || handles.Any(x => Below(x.Path, h.Path)))
                            throw new E2eeConflictException("A conflicting handle was opened after delete approval.");
                        Await(h.Directory ? projection.RmdirAsync(h.Path, lifetime) : projection.UnlinkAsync(h.Path, lifetime));
                    }
                }
                else if (h.Write || info.DeletePending && h.DeleteApproved)
                    MarkCloseFailed(); // an unconfirmed edit/delete was discarded, not saved
            }
            catch (Exception)
            {
                // Cleanup cannot return an NTSTATUS. Stop further writes until
                // unmount and surface the failure to the user; no blind retry.
                MarkCloseFailed();
            }
            finally
            {
                if (h.Id is ulong id)
                    try { Await(projection.ReleaseAsync(id)); }
                    catch { MarkCloseFailed(); }
            }
        }
    }
    public void CloseFile(string fileName, IDokanFileInfo info)
    {
        // Close without Cleanup has no authority to publish.
        lock (gate)
        {
            if (info.Context is not Handle h || !handles.Remove(h)) return;
            info.Context = null;
            if (h.Id is ulong id)
                try { Await(projection.ReleaseAsync(id)); }
                catch { MarkCloseFailed(); }
            if (h.Write || info.DeletePending && h.DeleteApproved) MarkCloseFailed();
        }
    }
    public NtStatus GetDiskFreeSpace(out long freeBytesAvailable, out long totalNumberOfBytes, out long totalNumberOfFreeBytes, IDokanFileInfo info)
    {
        long free = 0, total = 0;
        var status = Run(() =>
        {
            // This is a conservative virtual INITIAL reservation capacity,
            // not underlying host disk free and not a write guarantee.
            var hint = Await(session.ReadInitialCapacityAsync(lifetime));
            if (hint is null) return DokanResult.NotImplemented;
            total = hint.TotalPlainBytes;
            free = hint.AvailablePlainBytes;
            return DokanResult.Success;
        });
        freeBytesAvailable = totalNumberOfFreeBytes = free;
        totalNumberOfBytes = total;
        return status;
    }
    public NtStatus GetVolumeInformation(out string volumeName, out FileSystemFeatures features, out string fileSystemName,
        out uint maximumComponentLength, IDokanFileInfo info)
    {
        volumeName = "CistaNAS V8"; fileSystemName = "CistaNAS"; maximumComponentLength = 255;
        features = FileSystemFeatures.CasePreservedNames | FileSystemFeatures.SupportsRemoteStorage;
        return DokanResult.Success;
    }
    public NtStatus SetFileAttributes(string fileName, FileAttributes attributes, IDokanFileInfo info) => DokanResult.NotImplemented;
    public NtStatus SetFileTime(string fileName, DateTime? creationTime, DateTime? lastAccessTime, DateTime? lastWriteTime, IDokanFileInfo info) => DokanResult.NotImplemented;
    public NtStatus SetFileSecurity(string fileName, FileSystemSecurity security, AccessControlSections sections, IDokanFileInfo info) => TraceStatus("SetFileSecurity", DokanResult.AccessDenied);
    public NtStatus GetFileSecurity(string fileName, out FileSystemSecurity? security, AccessControlSections sections, IDokanFileInfo info)
    { security = null; return TraceStatus("GetFileSecurity", DokanResult.NotImplemented); }
    public NtStatus FindStreams(string fileName, out IList<FileInformation> streams, IDokanFileInfo info)
    { streams = []; return DokanResult.NotImplemented; }
    public NtStatus LockFile(string fileName, long offset, long length, IDokanFileInfo info) => DokanResult.NotImplemented;
    public NtStatus UnlockFile(string fileName, long offset, long length, IDokanFileInfo info) => DokanResult.NotImplemented;
    public NtStatus Mounted(string mountPoint, IDokanFileInfo info) => DokanResult.Success;
    private readonly TaskCompletionSource nativeDetached = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Task NativeDetached => nativeDetached.Task;
    public NtStatus Unmounted(IDokanFileInfo info)
    {
        nativeDetached.TrySetResult();
        return DokanResult.Success;
    }
    public void Dispose()
    {
        // Mark closed before disposing. Unmount/logout never publishes a draft.
        if (Interlocked.Exchange(ref closed, 1) != 0) return;
        lock (gate)
        {
            if (handles.Any(h => h.Write || h.DeleteApproved)) MarkCloseFailed();
            handles.Clear();
            session.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }
}
