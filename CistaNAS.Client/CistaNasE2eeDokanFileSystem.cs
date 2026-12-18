using System.Net;
using System.Security.AccessControl;
using CistaNAS.FileSystem;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V5;
using CistaNAS.Shared.Crypto.V7;
using DokanNet;
using DokanFileAccess = DokanNet.FileAccess;

namespace CistaNAS.Client;

/// <summary>
/// Windows/Dokan adapter for the OS-independent E2EE file-system layer.
/// No crypto or catalog logic belongs here; this class only translates Dokan calls.
/// </summary>
public sealed class CistaNasE2eeDokanFileSystem : IDokanOperations, IDisposable
{
    private readonly E2eeFileSystem _core;
    private readonly object _shareSync = new();
    private readonly Dictionary<string, List<ShareRegistration>> _openShares =
        new(StringComparer.OrdinalIgnoreCase);
    private int _disposed;

    public CistaNasE2eeDokanFileSystem(E2eeFileSystem core)
        => _core = core ?? throw new ArgumentNullException(nameof(core));

    public void Cleanup(string fileName, IDokanFileInfo info)
    {
        if (info.Context is not OpenContext context) return;
        info.Context = null;
        try
        {
            string? objectId = context.Handle?.FileId ?? context.DirectoryId;
            long? deleteRevision = context.DeleteRevision;
            string deletePath = context.CurrentPath.Length == 0
                ? ToCorePath(fileName) : context.CurrentPath;
            context.Handle?.Dispose();
            // A dirty writer can finalize between DeleteFile and Cleanup. For group
            // volumes the new content generation is the exact revision of that commit.
            // Never advance to an arbitrary later revision read after releasing the lease.
            if (deleteRevision is long confirmed && context.Handle is { CanWrite: true } writer
                && writer.ContentGeneration > confirmed)
                deleteRevision = writer.ContentGeneration;
            objectId ??= context.Handle?.FileId;
            context.Handle = null;
            if (info.DeletePending && objectId is string id)
                _core.DeleteIfUnchangedAsync(deletePath, id, confirmedRevision: deleteRevision).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceError("E2EE close failed: {0}", ex.Message);
            // Dokan Cleanup has no return value. FlushFileBuffers reports the error
            // synchronously; Cleanup still releases all local key material and locks.
        }
        finally
        {
            ReleaseShare(context);
            context.DisposeLocks();
        }
    }

    public void CloseFile(string fileName, IDokanFileInfo info)
    {
        // Cleanup owns handle lifetime. Dokan may call CloseFile after Cleanup.
    }

    public NtStatus CreateFile(string fileName, DokanFileAccess access, FileShare share,
        FileMode mode, FileOptions options, FileAttributes attributes, IDokanFileInfo info)
    {
        try
        {
            string path = ToCorePath(fileName);
            if (path.Length == 0)
            {
                info.IsDirectory = true;
                info.Context = new OpenContext(null, true);
                return DokanResult.Success;
            }

            bool wantsWrite = IsWriteAccess(access) || mode is FileMode.Create or FileMode.CreateNew or FileMode.Truncate;
            var existing = _core.GetEntryAsync(path).GetAwaiter().GetResult();
            // Dokan sets IsDirectory from the directory-only create request;
            // Windows need not set the Directory file attribute as well.
            bool requestsDirectory = info.IsDirectory || (attributes & FileAttributes.Directory) != 0;

            if (existing?.IsDirectory == true || requestsDirectory)
            {
                if (existing is not null && !existing.IsDirectory)
                    return DokanResult.NotADirectory;
                if (existing is null && mode is not (FileMode.Create or FileMode.CreateNew or FileMode.OpenOrCreate))
                    return DokanResult.PathNotFound;
                if (existing is not null && mode is FileMode.Create or FileMode.Truncate)
                    return DokanResult.AccessDenied;
                if (existing is not null && mode == FileMode.CreateNew)
                {
                    return DokanResult.FileExists;
                }
                var directoryContext = new OpenContext(null, true) { DirectoryId = existing?.Id };
                if (!TryRegisterShare(path, access, share, directoryContext))
                    return DokanResult.SharingViolation;
                try
                {
                    if (existing is null)
                    {
                        _core.CreateDirectoryAsync(path).GetAwaiter().GetResult();
                        existing = _core.GetEntryAsync(path).GetAwaiter().GetResult();
                        if (existing?.IsDirectory != true)
                            throw new IOException("The new directory could not be confirmed.");
                        directoryContext.DirectoryId = existing.Id;
                    }
                    info.IsDirectory = true;
                    directoryContext.CurrentPath = path;
                    info.Context = directoryContext;
                    return DokanResult.Success;
                }
                catch
                {
                    ReleaseShare(directoryContext);
                    throw;
                }
            }

            E2eeOpenDisposition disposition = mode switch
            {
                FileMode.Open => E2eeOpenDisposition.Open,
                FileMode.OpenOrCreate => E2eeOpenDisposition.OpenOrCreate,
                FileMode.CreateNew => E2eeOpenDisposition.CreateNew,
                FileMode.Create => E2eeOpenDisposition.CreateAlways,
                FileMode.Truncate => E2eeOpenDisposition.Truncate,
                _ => E2eeOpenDisposition.Open,
            };
            E2eeFileAccess fileAccess = wantsWrite ? E2eeFileAccess.ReadWrite : E2eeFileAccess.Read;
            var fileContext = new OpenContext(null, false);
            if (!TryRegisterShare(path, access, share, fileContext))
                return DokanResult.SharingViolation;
            try
            {
                E2eeFileHandle handle;
                if (existing is null && disposition == E2eeOpenDisposition.OpenOrCreate && !wantsWrite)
                {
                    // Windows OPEN_ALWAYS creates the file even when the desired access is read-only.
                    // Materialize an empty E2EE file with a private writer, then expose a read-only handle.
                    CreateEmptyFile(path);
                    handle = _core.OpenFileAsync(path, E2eeFileAccess.Read, E2eeOpenDisposition.Open)
                        .GetAwaiter().GetResult();
                }
                else
                {
                    handle = _core.OpenFileAsync(path, fileAccess, disposition)
                        .GetAwaiter().GetResult();
                }
                fileContext.Handle = handle;
                fileContext.CurrentPath = path;
                info.IsDirectory = false;
                info.Context = fileContext;
                return DokanResult.Success;
            }
            catch
            {
                ReleaseShare(fileContext);
                throw;
            }

        }
        catch (Exception ex)
        {
            return ToStatus(ex);
        }
    }

    public NtStatus ReadFile(string fileName, byte[] buffer, out int bytesRead, long offset, IDokanFileInfo info)
    {
        bytesRead = 0;
        if (info.Context is not OpenContext { Handle: not null } context || context.Handle.CanWrite && context.IsDirectory)
            return DokanResult.InvalidHandle;
        try
        {
            bytesRead = context.Handle.ReadAsync(buffer.AsMemory(), offset).GetAwaiter().GetResult();
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NtStatus WriteFile(string fileName, byte[] buffer, out int bytesWritten, long offset, IDokanFileInfo info)
    {
        bytesWritten = 0;
        if (info.Context is not OpenContext { Handle: not null } context || !context.Handle.CanWrite)
            return DokanResult.AccessDenied;
        try
        {
            context.Handle.WriteAsync(buffer, offset).GetAwaiter().GetResult();
            bytesWritten = buffer.Length;
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NtStatus FlushFileBuffers(string fileName, IDokanFileInfo info)
    {
        if (info.Context is not OpenContext { Handle: not null } context || !context.Handle.CanWrite)
            return DokanResult.Success;
        try
        {
            // A single filesystem flush can stage chunks and then commit the
            // catalog. Those requests may each complete before their HTTP
            // timeout but together exceed the normal Dokan callback budget.
            // Extend only this callback; the HTTP limits and all commit checks
            // still apply. Older drivers may reject the extension.
            _ = info.TryResetTimeout(60_000);
            context.Handle.FlushForDokanAsync().GetAwaiter().GetResult();
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NtStatus GetFileInformation(string fileName, out FileInformation fileInfo, IDokanFileInfo info)
    {
        fileInfo = new FileInformation { FileName = Leaf(fileName) };
        try
        {
            string path = ToCorePath(fileName);
            var entry = _core.GetEntryAsync(path).GetAwaiter().GetResult();
            if (entry is null) return DokanResult.FileNotFound;
            fileInfo.FileName = entry.Name.Length == 0 ? _core.VolumeName : entry.Name;
            fileInfo.Attributes = entry.IsDirectory ? FileAttributes.Directory : FileAttributes.Normal;
            fileInfo.Length = info.Context is OpenContext { Handle: not null } context
                ? context.Handle.Length
                : entry.Length;
            fileInfo.CreationTime = entry.CreatedAt == DateTimeOffset.MinValue
                ? null : entry.CreatedAt.LocalDateTime;
            fileInfo.LastWriteTime = entry.ModifiedAt == DateTimeOffset.MinValue
                ? null : entry.ModifiedAt.LocalDateTime;
            return DokanResult.Success;
        }
        catch (Exception ex)
        {
            return ToStatus(ex);
        }
    }

    public NtStatus FindFiles(string fileName, out IList<FileInformation> files, IDokanFileInfo info)
    {
        files = [];
        try
        {
            string path = ToCorePath(fileName);
            foreach (var entry in _core.ListDirectoryAsync(path).GetAwaiter().GetResult())
            {
                files.Add(new FileInformation
                {
                    FileName = entry.Name,
                    Attributes = entry.IsDirectory ? FileAttributes.Directory : FileAttributes.Normal,
                    Length = entry.Length,
                    CreationTime = entry.CreatedAt == DateTimeOffset.MinValue ? null : entry.CreatedAt.LocalDateTime,
                    LastWriteTime = entry.ModifiedAt == DateTimeOffset.MinValue ? null : entry.ModifiedAt.LocalDateTime,
                });
            }
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NtStatus FindFilesWithPattern(string fileName, string searchPattern,
        out IList<FileInformation> files, IDokanFileInfo info)
    {
        NtStatus status = FindFiles(fileName, out files, info);
        if (status != DokanResult.Success || searchPattern == "*") return status;
        files = files.Where(f => WildcardMatch(f.FileName, searchPattern)).ToArray();
        return DokanResult.Success;
    }

    // Dokan may revoke a pending deletion. Only Cleanup commits it.
    public NtStatus DeleteFile(string fileName, IDokanFileInfo info)
        => CheckDelete(fileName, info, directory: false);

    public NtStatus DeleteDirectory(string fileName, IDokanFileInfo info)
        => CheckDelete(fileName, info, directory: true);

    private NtStatus CheckDelete(string fileName, IDokanFileInfo info, bool directory)
    {
        if (!info.DeletePending) return DokanResult.Success;
        try
        {
            if (info.Context is not OpenContext context || context.IsDirectory != directory)
                return DokanResult.AccessDenied;
            string path = context.CurrentPath;
            if (path.Length == 0)
                return DokanResult.AccessDenied;
            if (!CanDeleteShare(path, context)) return DokanResult.SharingViolation;
            if (context.Handle is { FileId: null }) return DokanResult.Success;
            var entry = _core.GetEntryAsync(path).GetAwaiter().GetResult();
            if (entry is null) return DokanResult.FileNotFound;
            if (entry.IsDirectory != directory || entry.Id != (context.Handle?.FileId ?? context.DirectoryId))
                return DokanResult.AccessDenied;
            if (directory && _core.ListDirectoryAsync(path).GetAwaiter().GetResult().Count != 0)
                return NtStatus.DirectoryNotEmpty;
            context.DeleteRevision = entry.CatalogRevision;
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NtStatus MoveFile(string oldName, string newName, bool replace, IDokanFileInfo info)
    {
        try
        {
            if (info.Context is not OpenContext context) return DokanResult.AccessDenied;
            string source = context.CurrentPath;
            string destination = ToCorePath(newName);
            if (!CanDeleteShare(source, context)
                || replace && !CanDeleteShare(destination, context))
                return DokanResult.SharingViolation;
            if (context.Handle is { FileId: null } pending)
                pending.FlushAsync().GetAwaiter().GetResult();
            string? id = context.Handle?.FileId ?? context.DirectoryId;
            if (id is null) return DokanResult.AccessDenied;
            _core.MoveAsync(source, destination, replace,
                expectedSourceId: id, existingWriteLeaseToken: context.Handle?.WriteLeaseToken)
                .GetAwaiter().GetResult();
            MoveShareRegistration(source, destination, context);
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NtStatus SetEndOfFile(string fileName, long length, IDokanFileInfo info)
    {
        if (info.Context is not OpenContext { Handle: not null } context || !context.Handle.CanWrite)
            return DokanResult.AccessDenied;
        try
        {
            context.Handle.SetLengthAsync(length).GetAwaiter().GetResult();
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NtStatus SetAllocationSize(string fileName, long length, IDokanFileInfo info)
        => SetEndOfFile(fileName, length, info);

    public NtStatus GetDiskFreeSpace(out long freeBytesAvailable, out long totalNumberOfBytes,
        out long totalNumberOfFreeBytes, IDokanFileInfo info)
    {
        const long total = 100L * 1024 * 1024 * 1024 * 1024;
        freeBytesAvailable = total;
        totalNumberOfBytes = total;
        totalNumberOfFreeBytes = total;
        return DokanResult.Success;
    }

    public NtStatus GetVolumeInformation(out string volumeName, out FileSystemFeatures features,
        out string fileSystemName, out uint maximumComponentLength, IDokanFileInfo info)
    {
        volumeName = "CistaNAS E2EE";
        features = FileSystemFeatures.CasePreservedNames | FileSystemFeatures.SupportsRemoteStorage;
        fileSystemName = "CistaNAS";
        maximumComponentLength = 255;
        return DokanResult.Success;
    }

    public NtStatus GetFileSecurity(string fileName, out FileSystemSecurity? security,
        AccessControlSections sections, IDokanFileInfo info)
    {
        security = null;
        return DokanResult.AccessDenied;
    }

    public NtStatus SetFileSecurity(string fileName, FileSystemSecurity security,
        AccessControlSections sections, IDokanFileInfo info)
        => DokanResult.AccessDenied;

    public NtStatus Mounted(string mountPoint, IDokanFileInfo info) => DokanResult.Success;
    public NtStatus Unmounted(IDokanFileInfo info) => DokanResult.Success;

    public NtStatus FindStreams(string fileName, out IList<FileInformation> streams, IDokanFileInfo info)
    {
        streams = [];
        return DokanResult.NotImplemented;
    }

    public NtStatus SetFileAttributes(string fileName, FileAttributes attributes, IDokanFileInfo info)
        => DokanResult.Success;

    public NtStatus SetFileTime(string fileName, DateTime? creationTime, DateTime? lastAccessTime,
        DateTime? lastWriteTime, IDokanFileInfo info) => DokanResult.Success;

    public NtStatus LockFile(string fileName, long offset, long length, IDokanFileInfo info)
    {
        if (info.Context is not OpenContext { Handle: not null } context) return DokanResult.InvalidHandle;
        try
        {
            IE2eeFileLock handle = _core.LockAsync(context.Handle, offset, length, exclusive: true)
                .GetAwaiter().GetResult();
            context.Locks[(offset, length)] = handle;
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NtStatus UnlockFile(string fileName, long offset, long length, IDokanFileInfo info)
    {
        if (info.Context is not OpenContext context) return DokanResult.InvalidHandle;
        if (!context.Locks.Remove((offset, length), out var handle)) return DokanResult.InvalidParameter;
        try
        {
            handle.DisposeAsync().AsTask().GetAwaiter().GetResult();
            return DokanResult.Success;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _core.Dispose();
        lock (_shareSync) _openShares.Clear();
    }

    private static bool IsWriteAccess(DokanFileAccess access)
        => (access & (DokanFileAccess.WriteData | DokanFileAccess.GenericWrite |
                      DokanFileAccess.AppendData | DokanFileAccess.GenericAll)) != 0;

    private static bool WantsRead(DokanFileAccess access)
        => (access & (DokanFileAccess.ReadData | DokanFileAccess.GenericRead |
                      DokanFileAccess.GenericAll)) != 0;

    private static bool WantsDelete(DokanFileAccess access)
        => (access & (DokanFileAccess.Delete | DokanFileAccess.DeleteChild |
                      DokanFileAccess.GenericAll)) != 0;

    private static bool Allows(FileShare share, DokanFileAccess access)
    {
        if (WantsRead(access) && !share.HasFlag(FileShare.Read)) return false;
        if (IsWriteAccess(access) && !share.HasFlag(FileShare.Write)) return false;
        if (WantsDelete(access) && !share.HasFlag(FileShare.Delete)) return false;
        return true;
    }

    private void CreateEmptyFile(string path)
    {
        E2eeFileHandle creator = _core.OpenFileAsync(
            path, E2eeFileAccess.ReadWrite, E2eeOpenDisposition.OpenOrCreate)
            .GetAwaiter().GetResult();
        try
        {
            creator.FlushAsync().GetAwaiter().GetResult();
        }
        finally
        {
            creator.Dispose();
        }
    }

    private bool TryRegisterShare(string path, DokanFileAccess access, FileShare share, OpenContext context)
    {
        lock (_shareSync)
        {
            if (_openShares.TryGetValue(path, out var current))
            {
                foreach (var open in current)
                {
                    if (!Allows(open.Share, access) || !Allows(share, open.Access))
                        return false;
                }
            }

            current ??= [];
            current.Add(context.ShareRegistration = new ShareRegistration(path, context, access, share));
            _openShares[path] = current;
            return true;
        }
    }

    private bool CanDeleteShare(string path, OpenContext current)
    {
        lock (_shareSync)
        {
            if (!_openShares.TryGetValue(path, out var open)) return true;
            return open.All(item => ReferenceEquals(item.Context, current)
                || item.Share.HasFlag(FileShare.Delete));
        }
    }

    private void ReleaseShare(OpenContext context)
    {
        ShareRegistration? registration = context.ShareRegistration;
        if (registration is null) return;
        lock (_shareSync)
        {
            if (_openShares.TryGetValue(registration.Path, out var open))
            {
                open.Remove(registration);
                if (open.Count == 0) _openShares.Remove(registration.Path);
            }
            context.ShareRegistration = null;
        }
    }

    private void MoveShareRegistration(string oldPath, string newPath, OpenContext context)
    {
        lock (_shareSync)
        {
            var paths = _openShares.Keys.Where(path =>
                path.Equals(oldPath, StringComparison.OrdinalIgnoreCase) ||
                context.IsDirectory && path.StartsWith(oldPath + "/", StringComparison.OrdinalIgnoreCase)).ToArray();
            foreach (string path in paths)
            {
                var registrations = _openShares[path];
                _openShares.Remove(path);
                string moved = newPath + path[oldPath.Length..];
                foreach (var item in registrations)
                {
                    item.Path = moved;
                    item.Context.CurrentPath = moved;
                }
                // Handles to a replaced target no longer own the destination name.
                _openShares[moved] = registrations;
            }
        }
    }

    private static string ToCorePath(string fileName)
        => fileName.Replace('\\', '/').Trim('/');

    private static string Leaf(string fileName)
    {
        string path = ToCorePath(fileName);
        int slash = path.LastIndexOfAny(['\\', '/']);
        return slash >= 0 ? path[(slash + 1)..] : path;
    }

    private static bool WildcardMatch(string value, string pattern)
    {
        int v = 0, p = 0, star = -1, retry = 0;
        while (v < value.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(value[v])))
            {
                p++; v++; continue;
            }
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++; retry = v; continue;
            }
            if (star < 0) return false;
            p = star + 1;
            v = ++retry;
        }
        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }

    private static NtStatus ToStatus(Exception exception)
    {
        if (exception is HttpRequestException http)
        {
            return http.StatusCode switch
            {
                HttpStatusCode.NotFound => DokanResult.FileNotFound,
                HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized => DokanResult.AccessDenied,
                HttpStatusCode.Locked => DokanResult.SharingViolation,
                HttpStatusCode.Conflict => DokanResult.FileExists,
                HttpStatusCode.BadRequest => DokanResult.InvalidParameter,
                _ => DokanResult.InternalError,
            };
        }
        return exception switch
        {
            FileNotFoundException => DokanResult.FileNotFound,
            DirectoryNotFoundException => DokanResult.PathNotFound,
            UnauthorizedAccessException => DokanResult.AccessDenied,
            ArgumentException => DokanResult.InvalidParameter,
            E2eeIntegrityException => DokanResult.Unsuccessful,
            E2eeReadIntegrityChangedException => DokanResult.Unsuccessful,
            V5ReadIntegrityChangedException => DokanResult.Unsuccessful,
            V7ReadIntegrityChangedException => DokanResult.Unsuccessful,
            E2eeConflictException => DokanResult.SharingViolation,
            OperationCanceledException => DokanResult.NotReady,
            _ => DokanResult.InternalError,
        };
    }

    private sealed class OpenContext(E2eeFileHandle? handle, bool isDirectory) : IDisposable
    {
        public E2eeFileHandle? Handle { get; set; } = handle;
        public bool IsDirectory { get; } = isDirectory;
        public string CurrentPath { get; set; } = "";
        public string? DirectoryId { get; set; }
        public long? DeleteRevision { get; set; }
        public ShareRegistration? ShareRegistration { get; set; }
        public Dictionary<(long Offset, long Length), IE2eeFileLock> Locks { get; } = [];

        public void DisposeLocks()
        {
            foreach (IE2eeFileLock handle in Locks.Values)
            {
                try { handle.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
                catch { }
            }
            Locks.Clear();
        }

        public void Dispose() => DisposeLocks();
    }

    private sealed class ShareRegistration(
        string path, OpenContext context, DokanFileAccess access, FileShare share)
    {
        public string Path { get; set; } = path;
        public OpenContext Context { get; } = context;
        public DokanFileAccess Access { get; } = access;
        public FileShare Share { get; } = share;
    }
}
