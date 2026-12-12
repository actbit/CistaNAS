using SMBLibrary;

namespace CistaNAS.FileSystem.Smb;

/// <summary>
/// SMBLibrary のサーバーコールバックを共通 E2EE 層へ変換するファイルストア。
/// SMBの通信処理はSMBLibraryに任せるが、ファイル内容・名前・鍵をサーバーAPIへ
/// 渡すことはない。このクラスはローカルゲートウェイのプロセス内でだけ使用する。
/// </summary>
internal sealed class E2eeSmbFileStore : INTFileStore, IDisposable
{
    private readonly E2eeFileSystem _fileSystem;
    private int _disposed;

    public E2eeSmbFileStore(E2eeFileSystem fileSystem) => _fileSystem = fileSystem;

    public NTStatus CreateFile(out object handle, out FileStatus fileStatus, string fileName,
        AccessMask desiredAccess, SMBLibrary.FileAttributes fileAttributes, ShareAccess shareAccess,
        CreateDisposition createDisposition, CreateOptions createOptions, SecurityContext securityContext)
    {
        handle = null!;
        fileStatus = FileStatus.FILE_DOES_NOT_EXIST;
        try
        {
            string path = NormalizePath(fileName);
            bool directoryRequest = (createOptions & CreateOptions.FILE_DIRECTORY_FILE) != 0
                || (fileAttributes & SMBLibrary.FileAttributes.Directory) != 0;
            var existing = _fileSystem.GetEntryAsync(path).GetAwaiter().GetResult();
            bool writable = (desiredAccess & (AccessMask.GENERIC_WRITE | AccessMask.GENERIC_ALL | AccessMask.DELETE)) != 0;

            if (directoryRequest)
            {
                if (existing is not null && !existing.IsDirectory) return NTStatus.STATUS_NOT_A_DIRECTORY;
                if (existing is null)
                {
                    if (createDisposition is not (CreateDisposition.FILE_CREATE or CreateDisposition.FILE_OPEN_IF
                        or CreateDisposition.FILE_OVERWRITE_IF or CreateDisposition.FILE_SUPERSEDE))
                        return NTStatus.STATUS_OBJECT_PATH_NOT_FOUND;
                    _fileSystem.CreateDirectoryAsync(path).GetAwaiter().GetResult();
                    existing = _fileSystem.GetEntryAsync(path).GetAwaiter().GetResult();
                    fileStatus = FileStatus.FILE_CREATED;
                }
                else
                {
                    if (createDisposition == CreateDisposition.FILE_CREATE) return NTStatus.STATUS_OBJECT_NAME_COLLISION;
                    fileStatus = FileStatus.FILE_OPENED;
                }
                handle = new SmbOpenHandle(path, null, true);
                return NTStatus.STATUS_SUCCESS;
            }

            if (existing?.IsDirectory == true) return NTStatus.STATUS_FILE_IS_A_DIRECTORY;
            E2eeOpenDisposition disposition = createDisposition switch
            {
                CreateDisposition.FILE_OPEN => E2eeOpenDisposition.Open,
                CreateDisposition.FILE_CREATE => E2eeOpenDisposition.CreateNew,
                CreateDisposition.FILE_OPEN_IF => E2eeOpenDisposition.OpenOrCreate,
                CreateDisposition.FILE_OVERWRITE => E2eeOpenDisposition.Truncate,
                CreateDisposition.FILE_OVERWRITE_IF or CreateDisposition.FILE_SUPERSEDE => E2eeOpenDisposition.CreateAlways,
                _ => E2eeOpenDisposition.Open,
            };
            var file = _fileSystem.OpenFileAsync(path,
                writable ? E2eeFileAccess.ReadWrite : E2eeFileAccess.Read, disposition)
                .GetAwaiter().GetResult();
            fileStatus = existing is null
                ? FileStatus.FILE_CREATED
                : disposition is E2eeOpenDisposition.CreateAlways or E2eeOpenDisposition.Truncate
                    ? FileStatus.FILE_OVERWRITTEN
                    : FileStatus.FILE_OPENED;
            handle = new SmbOpenHandle(path, file, false);
            return NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus CloseFile(object handle)
    {
        if (handle is not SmbOpenHandle open) return NTStatus.STATUS_INVALID_HANDLE;
        Exception? flushFailure = null;
        try
        {
            // E2eeFileHandle.DisposeAsync is deliberately best-effort so that
            // OS teardown cannot strand a lease. SMB Close must still report a
            // failed final write to the caller, so flush before releasing it.
            if (open.File?.CanWrite == true)
                open.File.FlushAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex) { flushFailure = ex; }
        finally
        {
            try { open.Dispose(); }
            catch (Exception ex) { flushFailure ??= ex; }
        }
        return flushFailure is null ? NTStatus.STATUS_SUCCESS : ToStatus(flushFailure);
    }

    public NTStatus ReadFile(out byte[] data, object handle, long offset, int maxCount)
    {
        data = [];
        if (handle is not SmbOpenHandle { File: not null } open) return NTStatus.STATUS_INVALID_HANDLE;
        try
        {
            data = new byte[Math.Max(0, maxCount)];
            int read = open.File.ReadAsync(data, offset).GetAwaiter().GetResult();
            if (read != data.Length) Array.Resize(ref data, read);
            return NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { data = []; return ToStatus(ex); }
    }

    public NTStatus WriteFile(out int numberOfBytesWritten, object handle, long offset, byte[] data)
    {
        numberOfBytesWritten = 0;
        if (handle is not SmbOpenHandle { File: not null } open || !open.File.CanWrite)
            return NTStatus.STATUS_ACCESS_DENIED;
        try
        {
            open.File.WriteAsync(data, offset).GetAwaiter().GetResult();
            numberOfBytesWritten = data.Length;
            return NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus FlushFileBuffers(object handle)
    {
        if (handle is not SmbOpenHandle { File: not null } open) return NTStatus.STATUS_INVALID_HANDLE;
        try
        {
            open.File.FlushAsync().GetAwaiter().GetResult();
            return NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus LockFile(object handle, long offset, long length, bool exclusive)
    {
        if (handle is not SmbOpenHandle { File: not null } open) return NTStatus.STATUS_INVALID_HANDLE;
        try
        {
            IE2eeFileLock range = _fileSystem.LockAsync(open.File, offset, length, exclusive)
                .GetAwaiter().GetResult();
            open.Locks[(offset, length)] = range;
            return NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus UnlockFile(object handle, long offset, long length)
    {
        if (handle is not SmbOpenHandle open) return NTStatus.STATUS_INVALID_HANDLE;
        if (!open.Locks.Remove((offset, length), out IE2eeFileLock? range))
            return NTStatus.STATUS_RANGE_NOT_LOCKED;
        try
        {
            range.DisposeAsync().AsTask().GetAwaiter().GetResult();
            return NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus QueryDirectory(out List<QueryDirectoryFileInformation> fileInformation,
        object handle, string pattern, FileInformationClass fileInformationClass)
    {
        fileInformation = [];
        if (handle is not SmbOpenHandle { IsDirectory: true } open) return NTStatus.STATUS_NOT_A_DIRECTORY;
        try
        {
            foreach (var entry in _fileSystem.ListDirectoryAsync(open.Path).GetAwaiter().GetResult())
            {
                if (!WildcardMatch(entry.Name, pattern)) continue;
                fileInformation.Add(CreateDirectoryInformation(entry, fileInformationClass));
            }
            return NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus GetFileInformation(out SMBLibrary.FileInformation fileInformation,
        object handle, FileInformationClass fileInformationClass)
    {
        fileInformation = null!;
        if (handle is not SmbOpenHandle open) return NTStatus.STATUS_INVALID_HANDLE;
        try
        {
            var entry = _fileSystem.GetEntryAsync(open.Path).GetAwaiter().GetResult();
            if (entry is null) return NTStatus.STATUS_OBJECT_NAME_NOT_FOUND;
            fileInformation = CreateFileInformation(entry, fileInformationClass);
            return NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus SetFileInformation(object handle, SMBLibrary.FileInformation fileInformation)
    {
        if (handle is not SmbOpenHandle open) return NTStatus.STATUS_INVALID_HANDLE;
        try
        {
            switch (fileInformation)
            {
                case FileEndOfFileInformation end:
                    if (open.File is null || !open.File.CanWrite) return NTStatus.STATUS_ACCESS_DENIED;
                    open.File.SetLengthAsync(end.EndOfFile).GetAwaiter().GetResult();
                    return NTStatus.STATUS_SUCCESS;
                case FileAllocationInformation:
                    return NTStatus.STATUS_SUCCESS;
                case FileDispositionInformation disposition:
                    if (!disposition.DeletePending) return NTStatus.STATUS_SUCCESS;
                    _fileSystem.DeleteAsync(open.Path).GetAwaiter().GetResult();
                    return NTStatus.STATUS_SUCCESS;
                case FileRenameInformationType1 rename:
                    return Rename(open, rename.FileName, rename.ReplaceIfExists);
                case FileRenameInformationType2 rename:
                    return Rename(open, rename.FileName, rename.ReplaceIfExists);
                case FileBasicInformation:
                    // Timestamps are server-controlled metadata in the E2EE catalog.
                    return NTStatus.STATUS_SUCCESS;
                default:
                    return NTStatus.STATUS_NOT_IMPLEMENTED;
            }
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus GetFileSystemInformation(out FileSystemInformation fileSystemInformation,
        FileSystemInformationClass fileSystemInformationClass)
    {
        fileSystemInformation = null!;
        const long allocationUnits = 100L * 1024 * 1024 * 1024 * 1024 / 4096;
        try
        {
            FileSystemInformation? result = fileSystemInformationClass switch
            {
                FileSystemInformationClass.FileFsAttributeInformation => new FileFsAttributeInformation
                {
                    FileSystemAttributes = FileSystemAttributes.CasePreservedNames
                        | FileSystemAttributes.UnicodeOnDisk
                        | FileSystemAttributes.SupportsRemoteStorage
                        | FileSystemAttributes.SupportsEncryption,
                    MaximumComponentNameLength = 255,
                    FileSystemName = "CistaNAS",
                },
                FileSystemInformationClass.FileFsSizeInformation => new FileFsSizeInformation
                {
                    TotalAllocationUnits = allocationUnits,
                    AvailableAllocationUnits = allocationUnits,
                    SectorsPerAllocationUnit = 8,
                    BytesPerSector = 512,
                },
                FileSystemInformationClass.FileFsFullSizeInformation => new FileFsFullSizeInformation
                {
                    TotalAllocationUnits = allocationUnits,
                    CallerAvailableAllocationUnits = allocationUnits,
                    ActualAvailableAllocationUnits = allocationUnits,
                    SectorsPerAllocationUnit = 8,
                    BytesPerSector = 512,
                },
                FileSystemInformationClass.FileFsVolumeInformation => new FileFsVolumeInformation
                {
                    VolumeCreationTime = DateTime.UtcNow,
                    VolumeSerialNumber = 0xC15A0A5,
                    VolumeLabel = "CistaNAS E2EE",
                },
                FileSystemInformationClass.FileFsDeviceInformation => new FileFsDeviceInformation
                {
                    DeviceType = DeviceType.FileSystem,
                    Characteristics = DeviceCharacteristics.RemoteDevice,
                },
                FileSystemInformationClass.FileFsSectorSizeInformation => new FileFsSectorSizeInformation
                {
                    LogicalBytesPerSector = 512,
                    PhysicalBytesPerSectorForAtomicity = 4096,
                    PhysicalBytesPerSectorForPerformance = 4096,
                    FileSystemEffectivePhysicalBytesPerSectorForAtomicity = 4096,
                },
                _ => null,
            };
            fileSystemInformation = result!;
            return result is null ? NTStatus.STATUS_NOT_IMPLEMENTED : NTStatus.STATUS_SUCCESS;
        }
        catch (Exception ex) { return ToStatus(ex); }
    }

    public NTStatus SetFileSystemInformation(FileSystemInformation fileSystemInformation)
        => NTStatus.STATUS_NOT_SUPPORTED;

    public NTStatus GetSecurityInformation(out SecurityDescriptor securityDescriptor, object handle,
        SecurityInformation securityInformation)
    {
        securityDescriptor = null!;
        return NTStatus.STATUS_NOT_SUPPORTED;
    }

    public NTStatus SetSecurityInformation(object handle, SecurityInformation securityInformation,
        SecurityDescriptor securityDescriptor) => NTStatus.STATUS_NOT_SUPPORTED;

    public NTStatus NotifyChange(out object ioRequest, object handle, NotifyChangeFilter filter,
        bool watchTree, int outputBufferSize, OnNotifyChangeCompleted callback, object context)
    {
        ioRequest = null!;
        return NTStatus.STATUS_NOTIFY_CLEANUP;
    }

    public NTStatus Cancel(object ioRequest) => NTStatus.STATUS_CANCELLED;

    public NTStatus DeviceIOControl(object handle, uint controlCode, byte[] inputBuffer,
        out byte[] outputBuffer, int maxOutputResponse)
    {
        outputBuffer = [];
        return NTStatus.STATUS_NOT_SUPPORTED;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
    }

    private NTStatus Rename(SmbOpenHandle open, string requestedName, bool replace)
    {
        string destination = NormalizePath(requestedName);
        if (destination.Length == 0) return NTStatus.STATUS_OBJECT_NAME_INVALID;
        if (!requestedName.StartsWith("\\", StringComparison.Ordinal))
        {
            int slash = open.Path.LastIndexOf('/');
            destination = slash < 0 ? destination : $"{open.Path[..slash]}/{destination}";
        }
        _fileSystem.MoveAsync(open.Path, destination, replace).GetAwaiter().GetResult();
        open.Path = destination;
        return NTStatus.STATUS_SUCCESS;
    }

    private static QueryDirectoryFileInformation CreateDirectoryInformation(
        E2eeFileSystemEntry entry, FileInformationClass informationClass)
    {
        DateTime created = entry.CreatedAt == DateTimeOffset.MinValue ? DateTime.UtcNow : entry.CreatedAt.UtcDateTime;
        DateTime modified = entry.ModifiedAt == DateTimeOffset.MinValue ? created : entry.ModifiedAt.UtcDateTime;
        SMBLibrary.FileAttributes attributes = entry.IsDirectory
            ? SMBLibrary.FileAttributes.Directory : SMBLibrary.FileAttributes.Normal;
        return informationClass switch
        {
            FileInformationClass.FileBothDirectoryInformation => new FileBothDirectoryInformation
            {
                FileName = entry.Name, CreationTime = created, LastAccessTime = modified,
                LastWriteTime = modified, ChangeTime = modified, EndOfFile = entry.Length,
                AllocationSize = entry.Length, FileAttributes = attributes,
            },
            FileInformationClass.FileFullDirectoryInformation => new FileFullDirectoryInformation
            {
                FileName = entry.Name, CreationTime = created, LastAccessTime = modified,
                LastWriteTime = modified, ChangeTime = modified, EndOfFile = entry.Length,
                AllocationSize = entry.Length, FileAttributes = attributes,
            },
            FileInformationClass.FileNamesInformation => new FileNamesInformation { FileName = entry.Name },
            _ => new FileDirectoryInformation
            {
                FileName = entry.Name, CreationTime = created, LastAccessTime = modified,
                LastWriteTime = modified, ChangeTime = modified, EndOfFile = entry.Length,
                AllocationSize = entry.Length, FileAttributes = attributes,
            },
        };
    }

    private static SMBLibrary.FileInformation CreateFileInformation(
        E2eeFileSystemEntry entry, FileInformationClass informationClass)
    {
        DateTime created = entry.CreatedAt == DateTimeOffset.MinValue ? DateTime.UtcNow : entry.CreatedAt.UtcDateTime;
        DateTime modified = entry.ModifiedAt == DateTimeOffset.MinValue ? created : entry.ModifiedAt.UtcDateTime;
        SMBLibrary.FileAttributes attributes = entry.IsDirectory
            ? SMBLibrary.FileAttributes.Directory : SMBLibrary.FileAttributes.Normal;
        return informationClass switch
        {
            FileInformationClass.FileBasicInformation => new FileBasicInformation
            {
                CreationTime = new SetFileTime(created), LastAccessTime = new SetFileTime(modified),
                LastWriteTime = new SetFileTime(modified), ChangeTime = new SetFileTime(modified),
                FileAttributes = attributes,
            },
            FileInformationClass.FileStandardInformation => new FileStandardInformation
            {
                AllocationSize = entry.Length, EndOfFile = entry.Length, NumberOfLinks = 1,
                Directory = entry.IsDirectory,
            },
            _ => new FileNetworkOpenInformation
            {
                CreationTime = created, LastAccessTime = modified, LastWriteTime = modified,
                ChangeTime = modified, AllocationSize = entry.Length, EndOfFile = entry.Length,
                FileAttributes = attributes, IsDirectory = entry.IsDirectory,
            },
        };
    }

    private static string NormalizePath(string path)
        => path.Replace('\\', '/').Trim('/');

    private static bool WildcardMatch(string value, string? pattern)
    {
        if (string.IsNullOrEmpty(pattern) || pattern == "*") return true;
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

    private static NTStatus ToStatus(Exception exception) => exception switch
    {
        FileNotFoundException => NTStatus.STATUS_OBJECT_NAME_NOT_FOUND,
        DirectoryNotFoundException => NTStatus.STATUS_OBJECT_PATH_NOT_FOUND,
        UnauthorizedAccessException => NTStatus.STATUS_ACCESS_DENIED,
        E2eeConflictException => NTStatus.STATUS_SHARING_VIOLATION,
        ArgumentException => NTStatus.STATUS_INVALID_PARAMETER,
        OperationCanceledException => NTStatus.STATUS_CANCELLED,
        _ => NTStatus.STATUS_DATA_ERROR,
    };

    private sealed class SmbOpenHandle(string path, E2eeFileHandle? file, bool isDirectory) : IDisposable
    {
        public string Path { get; set; } = path;
        public E2eeFileHandle? File { get; } = file;
        public bool IsDirectory { get; } = isDirectory;
        public Dictionary<(long Offset, long Length), IE2eeFileLock> Locks { get; } = [];

        public void Dispose()
        {
            foreach (IE2eeFileLock range in Locks.Values)
            {
                try { range.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
                catch { }
            }
            Locks.Clear();
            File?.Dispose();
        }
    }
}
