using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using FuseDotNet;
using LTRData.Extensions.Native.Memory;

#pragma warning disable CA1416

namespace CistaNAS.FileSystem.Fuse;

/// <summary>
/// FUSE 3 callback implementation for Linux.
/// The callbacks deliberately contain no cryptographic or catalog logic; all
/// filesystem state is owned by <see cref="E2eeFuseAdapter"/>.
/// </summary>
internal sealed class LinuxE2eeFuseOperations : IFuseOperations, IFuseRenameWithFlags, IFuseInitWithConfig, IFuseTruncateWithFileInfo
{
    private readonly ILinuxFuseBackend _adapter;
    private readonly bool _directIo;

    public LinuxE2eeFuseOperations(ILinuxFuseBackend adapter, bool directIo = false)
        => (_adapter, _directIo) = (adapter, directIo);

    public PosixResult OpenDir(ReadOnlyNativeMemory<byte> path, ref FuseFileInfo info)
        => Run(() =>
        {
            E2eeFuseStat stat = Wait(_adapter.GetAttrAsync(PathOf(path)));
            return stat.IsDirectory ? PosixResult.Success : PosixResult.ENOTDIR;
        });

    public PosixResult GetAttr(ReadOnlyNativeMemory<byte> path, out FuseFileStat stat,
        ref FuseFileInfo info)
    {
        FuseFileStat value = default;
        // libfuse passes a null file-info pointer for path-based stat.
        ulong handle = 0;
        bool useOpenSnapshot = (_adapter.Options.ReadOnly || !_adapter.Options.CommitOnRelease) && !Unsafe.IsNullRef(ref info)
            && TryGetHandle(info, out handle);
        PosixResult result = Run(() =>
        {
            value = ToFuseStat(useOpenSnapshot
                ? _adapter.GetOpenFileAttr(handle)
                : Wait(_adapter.GetAttrAsync(PathOf(path))));
            return PosixResult.Success;
        });
        stat = value;
        return result;
    }

    public PosixResult Read(ReadOnlyNativeMemory<byte> path, NativeMemory<byte> buffer,
        long offset, out int bytesRead, ref FuseFileInfo info)
    {
        var currentInfo = info;
        int value = 0;
        byte[] copy = new byte[buffer.Length];
        PosixResult result = Run(() =>
        {
            if (!TryGetHandle(currentInfo, out ulong handle)) return PosixResult.EBADF;
            if (offset < 0) return PosixResult.EINVAL;
            value = Wait(_adapter.ReadAsync(handle, copy, offset));
            return PosixResult.Success;
        });
        if (result == PosixResult.Success && value > 0)
            copy.AsSpan(0, value).CopyTo(buffer.Span);
        CryptographicOperations.ZeroMemory(copy);
        bytesRead = value;
        return result;
    }

    public PosixResult ReadDir(ReadOnlyNativeMemory<byte> path,
        out IEnumerable<FuseDirEntry> entries, ref FuseFileInfo info, long offset,
        FuseReadDirFlags flags)
    {
        IEnumerable<FuseDirEntry> value = Array.Empty<FuseDirEntry>();
        PosixResult result = Run(() =>
        {
            if (offset < 0) return PosixResult.EINVAL;
            string directory = PathOf(path);
            E2eeFuseStat directoryStat = Wait(_adapter.GetAttrAsync(directory));
            if (!directoryStat.IsDirectory) return PosixResult.ENOTDIR;

            var all = new List<FuseDirEntry>
            {
                new(".", 1, (FuseFillDirFlags)0, ToFuseStat(directoryStat)),
                new("..", 2, (FuseFillDirFlags)0,
                    ToFuseStat(Wait(_adapter.GetAttrAsync(ParentPath(directory)))))
            };
            foreach (E2eeFuseDirectoryEntry entry in Wait(_adapter.ReadDirAsync(directory)))
            {
                string childPath = Combine(directory, entry.Name);
                var childStat = new E2eeFuseStat(childPath, entry.IsDirectory, entry.Length,
                    entry.CreatedAt, entry.ModifiedAt, 0);
                all.Add(new FuseDirEntry(entry.Name, all.Count + 1, (FuseFillDirFlags)0,
                    ToFuseStat(childStat)));
            }

            int start = checked((int)Math.Min(offset, all.Count));
            value = all.Skip(start).ToArray();
            return PosixResult.Success;
        });
        entries = value;
        return result;
    }

    public PosixResult Open(ReadOnlyNativeMemory<byte> path, ref FuseFileInfo info)
    {
        var currentInfo = info;
        PosixResult result = Run(() =>
        {
            PosixOpenFlags flags = currentInfo.flags;
            bool write = flags.HasFlag(PosixOpenFlags.Write) || flags.HasFlag(PosixOpenFlags.ReadWrite);
            bool truncate = flags.HasFlag(PosixOpenFlags.Truncate);
            if (_adapter.Options.ReadOnly && (write || truncate)) return PosixResult.EROFS;
            string name = PathOf(path);
            bool writeOnly = flags.HasFlag(PosixOpenFlags.Write) && !flags.HasFlag(PosixOpenFlags.ReadWrite)
                && !flags.HasFlag(PosixOpenFlags.Append);
            ulong handle = _adapter is ILinuxFuseExactExistingAccess capability
                ? Wait(capability.OpenExistingAsync(name, write, writeOnly, truncate, append: flags.HasFlag(PosixOpenFlags.Append)))
                : Wait(_adapter.OpenAsync(name, write, create: false, truncate));
            currentInfo.Context = handle;
            return PosixResult.Success;
        });
        info = currentInfo;
        return result;
    }

    public void Init(ref FuseConnInfo connInfo) { }

    public void Init(ref FuseConnInfo connInfo, ref FuseConfig config)
    {
        if (_directIo) config.direct_io = 1;
    }

    public PosixResult Access(ReadOnlyNativeMemory<byte> path, PosixAccessMode mode)
        => Run(() =>
        {
            E2eeFuseStat stat = Wait(_adapter.GetAttrAsync(PathOf(path)));
            if (mode.HasFlag(PosixAccessMode.Write) && _adapter.Options.ReadOnly)
                return PosixResult.EROFS;
            if (mode.HasFlag(PosixAccessMode.Execute) && !stat.IsDirectory)
                return PosixResult.EACCES;
            return PosixResult.Success;
        });

    public PosixResult StatFs(ReadOnlyNativeMemory<byte> path, out FuseVfsStat stat)
    {
        stat = new FuseVfsStat
        {
            f_bsize = 4096,
            f_frsize = 4096,
            // The remote service does not expose quota through the E2EE
            // catalog. Advertise a large logical volume rather than leaking a
            // server-side storage size.
            f_blocks = 1_000_000_000,
            f_bfree = 1_000_000_000,
            f_bavail = 1_000_000_000,
            f_files = 1_000_000_000,
            f_ffree = 1_000_000_000,
            f_favail = 1_000_000_000,
            f_namemax = OrdinaryFuseAdapter.MaxNameUtf8Bytes
        };
        return PosixResult.Success;
    }

    public PosixResult FSyncDir(ReadOnlyNativeMemory<byte> path, bool datasync,
        ref FuseFileInfo info)
        => PosixResult.Success;

    public PosixResult ReadLink(ReadOnlyNativeMemory<byte> path, NativeMemory<byte> buffer)
        => PosixResult.ENOTSUP;

    public PosixResult ReleaseDir(ReadOnlyNativeMemory<byte> path, ref FuseFileInfo info)
        => PosixResult.Success;

    public PosixResult Link(ReadOnlyNativeMemory<byte> from, ReadOnlyNativeMemory<byte> to)
        => PosixResult.ENOTSUP;

    public PosixResult MkDir(ReadOnlyNativeMemory<byte> path, PosixFileMode mode)
        => Run(() =>
        {
            Wait(_adapter.MkdirAsync(PathOf(path)));
            return PosixResult.Success;
        });

    public PosixResult Release(ReadOnlyNativeMemory<byte> path, ref FuseFileInfo info)
    {
        var currentInfo = info;
        PosixResult result = Run(() =>
        {
            if (TryGetHandle(currentInfo, out ulong handle))
                Wait(_adapter.ReleaseAsync(handle));
            currentInfo.Context = null;
            return PosixResult.Success;
        });
        info = currentInfo;
        return result;
    }

    public PosixResult RmDir(ReadOnlyNativeMemory<byte> path)
        => Run(() =>
        {
            Wait(_adapter.RmdirAsync(PathOf(path)));
            return PosixResult.Success;
        });

    public PosixResult FSync(ReadOnlyNativeMemory<byte> path, bool datasync,
        ref FuseFileInfo info)
    {
        var currentInfo = info;
        PosixResult result = Run(() =>
        {
            if (!TryGetHandle(currentInfo, out ulong handle)) return PosixResult.EBADF;
            Wait(_adapter.FsyncAsync(handle));
            return PosixResult.Success;
        });
        info = currentInfo;
        return result;
    }

    public PosixResult Unlink(ReadOnlyNativeMemory<byte> path)
        => Run(() =>
        {
            Wait(_adapter.UnlinkAsync(PathOf(path)));
            return PosixResult.Success;
        });

    public PosixResult Write(ReadOnlyNativeMemory<byte> path, ReadOnlyNativeMemory<byte> buffer,
        long offset, out int bytesWritten, ref FuseFileInfo info)
    {
        var currentInfo = info;
        int value = 0;
        PosixResult result = Run(() =>
        {
            if (!TryGetHandle(currentInfo, out ulong handle)) return PosixResult.EBADF;
            if (offset < 0) return PosixResult.EINVAL;
            byte[] copy = buffer.Span.ToArray();
            try
            {
                Wait(_adapter.WriteAsync(handle, copy, offset));
                value = copy.Length;
                return PosixResult.Success;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
            }
        });
        info = currentInfo;
        bytesWritten = value;
        return result;
    }

    public PosixResult SymLink(ReadOnlyNativeMemory<byte> from, ReadOnlyNativeMemory<byte> to)
        => PosixResult.ENOTSUP;

    public PosixResult Flush(ReadOnlyNativeMemory<byte> path, ref FuseFileInfo info)
    {
        var currentInfo = info;
        PosixResult result = Run(() =>
        {
            if (!TryGetHandle(currentInfo, out ulong handle)) return PosixResult.EBADF;
            Wait(_adapter.FlushAsync(handle));
            return PosixResult.Success;
        });
        info = currentInfo;
        return result;
    }

    public PosixResult Rename(ReadOnlyNativeMemory<byte> from, ReadOnlyNativeMemory<byte> to)
        => Rename(from, to, FuseRenameFlags.None);

    public PosixResult Rename(ReadOnlyNativeMemory<byte> from, ReadOnlyNativeMemory<byte> to,
        FuseRenameFlags flags)
        => Run(() =>
        {
            string source = PathOf(from);
            string destination = PathOf(to);
            if (flags.HasFlag(FuseRenameFlags.Exchange)) return PosixResult.ENOTSUP;
            bool replace = !flags.HasFlag(FuseRenameFlags.NoReplace);
            if (!replace)
            {
                try
                {
                    if (Wait(_adapter.GetAttrAsync(destination)) is not null) return PosixResult.EEXIST;
                }
                catch (FileNotFoundException) { } // An absent destination permits no-replace rename.
                catch (DirectoryNotFoundException) { } // The backend still validates the actual parent.
            }
            Wait(_adapter.RenameAsync(source, destination, replace));
            return PosixResult.Success;
        });

    public PosixResult Truncate(ReadOnlyNativeMemory<byte> path, long length, ref FuseFileInfo info)
    {
        if (Unsafe.IsNullRef(ref info)) return Truncate(path, length);
        if (!TryGetHandle(info, out ulong handle)) return PosixResult.EBADF;
        return Run(() => { Wait(_adapter.TruncateAsync(handle, length)); return PosixResult.Success; });
    }

    public PosixResult Truncate(ReadOnlyNativeMemory<byte> path, long length)
        => Run(() =>
        {
            if (length < 0) return PosixResult.EINVAL;
            string value = PathOf(path);
            ulong handle = Wait(_adapter.OpenAsync(value, write: true, create: false, truncate: false));
            try
            {
                Wait(_adapter.TruncateAsync(handle, length));
                // truncate(path) has no open descriptor to receive a later
                // FUSE FLUSH, so this syscall is its persistence boundary.
                Wait(_adapter.FlushAsync(handle));
                return PosixResult.Success;
            }
            finally
            {
                Wait(_adapter.ReleaseAsync(handle));
            }
        });

    public PosixResult UTime(ReadOnlyNativeMemory<byte> path, TimeSpec atime, TimeSpec mtime,
        ref FuseFileInfo info)
        // Timestamps are server-owned catalog metadata. Silently accepting a
        // client-side utimens request would create false metadata guarantees.
        => PosixResult.ENOTSUP;

    public PosixResult Create(ReadOnlyNativeMemory<byte> path, int mode, ref FuseFileInfo info)
    {
        var currentInfo = info;
        PosixResult result = Run(() =>
        {
            PosixOpenFlags flags = currentInfo.flags;
            bool truncate = flags.HasFlag(PosixOpenFlags.Truncate);
            ulong handle = _adapter is V8FuseNamedProjection v8
                ? Wait(v8.OpenCreatedAsync(PathOf(path), truncate, flags.HasFlag(PosixOpenFlags.CreateNew),
                    flags.HasFlag(PosixOpenFlags.Append)))
                : Wait(_adapter.OpenAsync(PathOf(path), write: true, create: true, truncate,
                    exclusive: flags.HasFlag(PosixOpenFlags.CreateNew)));
            currentInfo.Context = handle;
            return PosixResult.Success;
        });
        info = currentInfo;
        return result;
    }

    public PosixResult IoCtl(ReadOnlyNativeMemory<byte> path, int command, IntPtr arg,
        ref FuseFileInfo info, FuseIoctlFlags flags, IntPtr data)
        => PosixResult.ENOTSUP;

    public PosixResult ChMod(NativeMemory<byte> path, PosixFileMode mode)
        => PosixResult.ENOTSUP;

    public PosixResult ChOwn(NativeMemory<byte> path, int uid, int gid)
        => PosixResult.ENOTSUP;

    public PosixResult FAllocate(NativeMemory<byte> path, FuseAllocateMode mode,
        long offset, long length, ref FuseFileInfo info)
        => PosixResult.ENOTSUP;

    private static string PathOf(ReadOnlyNativeMemory<byte> path)
        => Encoding.UTF8.GetString(path.Span);

    private static string PathOf(NativeMemory<byte> path)
        => Encoding.UTF8.GetString(path.Span);

    private static string ParentPath(string path)
    {
        string normalized = path.Trim('/');
        int index = normalized.LastIndexOf('/');
        return index < 0 ? string.Empty : normalized[..index];
    }

    private static string Combine(string parent, string name)
        => parent.Trim('/').Length == 0 ? name : $"{parent.Trim('/')}/{name}";

    private static FuseFileStat ToFuseStat(E2eeFuseStat stat)
    {
        DateTimeOffset timestamp = stat.ModifiedAt == DateTimeOffset.MinValue
            ? DateTimeOffset.UtcNow : stat.ModifiedAt;
        PosixFileMode mode = stat.IsDirectory
            ? PosixFileMode.Directory | PosixFileMode.OwnerAll
                | PosixFileMode.GroupReadExecute | PosixFileMode.OthersReadExecute
            : PosixFileMode.Regular | PosixFileMode.OwnerReadWrite
                | PosixFileMode.GroupRead | PosixFileMode.OthersRead;
        return new FuseFileStat
        {
            st_mode = mode,
            st_nlink = stat.IsDirectory ? 2 : 1,
            st_size = stat.Length,
            st_blksize = 4096,
            st_blocks = Math.Max(1, (stat.Length + 511) / 512),
            st_birthtim = new TimeSpec(stat.CreatedAt == DateTimeOffset.MinValue ? timestamp : stat.CreatedAt),
            st_atim = new TimeSpec(timestamp),
            st_ctim = new TimeSpec(timestamp),
            st_mtim = new TimeSpec(timestamp)
        };
    }

    private static bool TryGetHandle(FuseFileInfo info, out ulong handle)
    {
        if (info.Context is ulong value)
        {
            handle = value;
            return true;
        }
        if (info.Context is long signed && signed >= 0)
        {
            handle = (ulong)signed;
            return true;
        }
        handle = 0;
        return false;
    }

    private static PosixResult Run(Func<PosixResult> callback)
    {
        try
        {
            return callback();
        }
        catch (Exception exception)
        {
            // Optional fixture-only diagnostic: no names, file paths, tokens,
            // exception messages or HTTP response bodies are emitted.
            if (Environment.GetEnvironmentVariable("CISTANAS_QA_V8_FUSE_DIAGNOSTICS") == "1")
                Console.Error.WriteLine($"V8_QA_FUSE_CALLBACK {exception.GetType().Name} HTTP={(exception is HttpRequestException { StatusCode: { } status } ? (int)status : 0)} ERRNO={ToError(exception)}");
            return ToError(exception);
        }
    }

    private static PosixResult ToError(Exception exception)
        => exception switch
        {
            FileNotFoundException or DirectoryNotFoundException => PosixResult.ENOENT,
            E2eeFileExistsException => PosixResult.EEXIST,
            E2eeDirectoryNotEmptyException => PosixResult.ENOTEMPTY,
            OrdinaryFuseLimitException or V8FuseWriteLimitException => PosixResult.EFBIG,
            PathTooLongException => PosixResult.ENAMETOOLONG,
            NotSupportedException => PosixResult.ENOTSUP,
            HttpRequestException { StatusCode: System.Net.HttpStatusCode.PreconditionFailed } => PosixResult.EBUSY,
            E2eePathIsDirectoryException => PosixResult.EISDIR,
            UnauthorizedAccessException => PosixResult.EACCES,
            ArgumentException or ArgumentOutOfRangeException => PosixResult.EINVAL,
            E2eeIntegrityException => PosixResult.EIO,
            E2eeConflictException => PosixResult.EBUSY,
            ObjectDisposedException => PosixResult.EIO,
            _ => PosixResult.EIO
        };

    private static T Wait<T>(Task<T> task) => task.GetAwaiter().GetResult();

    private static void Wait(Task task) => task.GetAwaiter().GetResult();

    public void Dispose()
    {
        // File handles are owned and zeroized by E2eeFuseAdapter. FUSE calls
        // Release before disposing this callback object during normal unmount.
    }
}

/// <summary>Lifecycle host for Linux libfuse3.</summary>
public sealed class LinuxE2eeFuseMountHost : IE2eeFuseMountHost, IDisposable
{
    private readonly object _sync = new();
    private FuseService? _service;
    private string? _mountPoint;
    private int _disposed;

    /// <summary>Runs a private, read-only mount until libfuse exits or another process unmounts it.</summary>
    public static void RunReadOnlyForeground(E2eeFuseAdapter adapter, bool directIo = false)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("Linux FUSE3 requires Linux.");
        var options = adapter.Options;
        if (options.Platform != E2eeFusePlatform.LinuxFuse3 || !options.ReadOnly || options.AllowOther)
            throw new ArgumentException("A private, read-only Linux FUSE3 adapter is required.", nameof(adapter));

        // FuseService.TryUnmount calls umount(2) directly, which can fail for ordinary users.
        // The foreground loop instead supports libfuse signals and the unprivileged fusermount3 helper.
        // The default page cache supports shared mmap. Applications that need to opt out
        // of kernel file caching can explicitly request direct I/O.
        using var operations = new LinuxE2eeFuseOperations(adapter, directIo);
        // Use libfuse's worker pool; a slow data request must not block unrelated callbacks.
        // Refresh path attributes after the last open handle releases its catalog version.
        operations.Mount(["cistanas-e2ee", "-f", "-o",
            "ro,nodev,nosuid,noexec,attr_timeout=0", options.MountPoint]);
    }

    public static void RunWritableForeground(E2eeFuseAdapter adapter) => RunWritable(adapter);

    public static void RunWritableForeground(OrdinaryFuseAdapter adapter) => RunWritable(adapter);

    // This backend is only used by the real-kernel V8 coordinator fixture.
    // Exercise the same libfuse dispatch/exit lifecycle as packaged V8 mounts,
    // rather than the legacy multithreaded worker join on external detach.
    internal static void RunWritableForeground(V8FuseFixtureBackend adapter) => RunWritable(adapter, singleThreaded: true);

    internal static void RunWritableForeground(V8FuseNamedProjection adapter) => RunWritable(adapter, singleThreaded: true);

    internal static void RunV8OwnerForeground(V8FuseNamedProjection adapter)
    {
        if (!adapter.Options.ReadOnly)
        {
            RunWritable(adapter, singleThreaded: true);
            return;
        }
        // V8's qualified packaged lifecycle also dispatches a single callback
        // loop. Avoid the raw libfuse multithread worker join on external detach.
        // Legacy E2EE and ordinary foreground mounts retain their worker pools.
        using var operations = new LinuxE2eeFuseOperations(adapter, directIo: true);
        operations.Mount(["cistanas-v8-owner", "-f", "-s", "-o", "ro,nodev,nosuid,noexec,attr_timeout=0", adapter.Options.MountPoint]);
    }

    internal static void RunKnownLengthFixtureForeground(ILinuxFuseBackend adapter)
    {
        if (adapter is not ILinuxFuseExactExistingAccess || !OperatingSystem.IsLinux()
            || adapter.Options.CommitOnRelease || adapter.Options.AllowOther)
            throw new ArgumentException("An explicit private exact-access mount with no release commit is required.", nameof(adapter));
        RunWritable(adapter);
    }

    private static void RunWritable(ILinuxFuseBackend adapter, bool singleThreaded = false)
    {
        using var operations = new LinuxE2eeFuseOperations(adapter, directIo: true);
        // The V8 foreground path must terminate reliably after fusermount3 -u.
        // Use the supported libfuse single-loop mode, matching the existing
        // packaged V8 session, without altering legacy mount concurrency.
        string[] arguments = singleThreaded
            ? ["cistanas-e2ee", "-f", "-s", "-o", "rw,nodev,nosuid,noexec,attr_timeout=0", adapter.Options.MountPoint]
            : ["cistanas-e2ee", "-f", "-o", "rw,nodev,nosuid,noexec,attr_timeout=0", adapter.Options.MountPoint];
        operations.Mount(arguments);
    }

    public Task MountAsync(E2eeFuseAdapter adapter, E2eeFuseMountOptions options,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentNullException.ThrowIfNull(options);
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("Linux FUSE3ホストはLinux上で実行してください。");
        if (options.Platform != E2eeFusePlatform.LinuxFuse3)
            throw new ArgumentException("LinuxホストにはLinuxFuse3設定を指定してください。", nameof(options));
        ct.ThrowIfCancellationRequested();

        lock (_sync)
        {
            if (_service is not null) throw new InvalidOperationException("FUSEは既にマウントされています。");
            var operations = new LinuxE2eeFuseOperations(adapter);
            var arguments = new List<string> { "cistanas-e2ee" };
            if (options.Foreground) arguments.Add("-f");
            arguments.Add("-s");
            if (options.ReadOnly) arguments.Add("-r");
            if (options.AllowOther)
            {
                arguments.Add("-o");
                arguments.Add("allow_other");
            }
            arguments.Add(options.MountPoint);

            var service = new FuseService(operations, arguments.ToArray());
            try
            {
                service.Start();
            }
            catch
            {
                service.Dispose();
                throw;
            }
            _service = service;
            _mountPoint = options.MountPoint;
        }
        return Task.CompletedTask;
    }

    public async Task UnmountAsync(CancellationToken ct)
    {
        FuseService? service;
        string? mountPoint;
        lock (_sync)
        {
            service = _service;
            mountPoint = _mountPoint;
        }
        if (service is null || mountPoint is null) return;
        ct.ThrowIfCancellationRequested();
        if (service.Running)
            global::FuseDotNet.Fuse.TryUnmount(mountPoint, out _);
        await service.WaitForExitAsync().AsTask().WaitAsync(ct);
        lock (_sync)
        {
            if (ReferenceEquals(_service, service))
            {
                service.Dispose();
                _service = null;
                _mountPoint = null;
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { UnmountAsync(CancellationToken.None).GetAwaiter().GetResult(); }
        catch { }
    }
}

#pragma warning restore CA1416
