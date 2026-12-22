using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>
/// macFUSE host using the libfuse3 C ABI exposed by current macFUSE releases.
/// The native callback table is kept here so the shared E2EE layer remains
/// platform independent.
/// </summary>
public sealed class MacFuseMountHost : IE2eeFuseMountHost, IDisposable
{
    private readonly object _sync = new();
    private MacFuseNativeContext? _context;
    private int _disposed;

    public Task MountAsync(E2eeFuseAdapter adapter, E2eeFuseMountOptions options,
        CancellationToken ct) => MountCoreAsync(adapter, options, ct);

    // Private experimental bridge only; there is no activated macOS V8 client
    // launcher. The native callback table and managed legacy entry are unchanged.
    internal Task MountV8ReadOnlyAsync(V8FuseNamedProjection adapter, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        if (!OperatingSystem.IsMacOS() || !MacFuseNativeContext.HasKnownRuntimeFiles())
            throw new PlatformNotSupportedException("The V8 read-only mount requires supported preinstalled macFUSE/libfuse3.");
        if (!adapter.Options.ReadOnly || adapter.Options.CommitOnRelease || adapter.Options.AllowOther)
            throw new ArgumentException("The private V8 macFUSE bridge is read-only at both host and backend.");
        return MountCoreAsync(adapter, adapter.Options, ct);
    }

    private Task MountCoreAsync(ILinuxFuseBackend adapter, E2eeFuseMountOptions options,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentNullException.ThrowIfNull(options);
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (!OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("macFUSEホストはmacOS上で実行してください。");
        if (options.Platform != E2eeFusePlatform.MacFuse)
            throw new ArgumentException("macFUSEホストにはMacFuse設定を指定してください。", nameof(options));
        ct.ThrowIfCancellationRequested();

        lock (_sync)
        {
            if (_context is not null) throw new InvalidOperationException("macFUSEは既にマウントされています。");
            var context = new MacFuseNativeContext(adapter, options);
            try
            {
                context.Start();
                _context = context;
            }
            catch
            {
                context.Dispose();
                throw;
            }
        }
        return Task.CompletedTask;
    }

    public async Task UnmountAsync(CancellationToken ct)
    {
        MacFuseNativeContext? context;
        lock (_sync) context = _context;
        if (context is null) return;

        await context.UnmountAsync(ct);
        lock (_sync)
        {
            if (ReferenceEquals(_context, context))
            {
                context.Dispose();
                _context = null;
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

internal sealed class MacFuseNativeContext : IDisposable
{
    private const int EACCES = 13;
    private const int EBADF = 9;
    private const int EEXIST = 17;
    private const int EINVAL = 22;
    private const int EIO = 5;
    private const int ENOENT = 2;
    private const int ENOTDIR = 20;
    private const int EROFS = 30;
    private const int ENOTSUP = 95;

    private const int O_WRONLY = 1;
    private const int O_RDWR = 2;
    private const int O_CREAT = 0x40;
    private const int O_EXCL = 0x80;
    private const int O_TRUNC = 0x200;

    private const ushort S_IFREG = 0x8000;
    private const ushort S_IFDIR = 0x4000;
    private const ushort S_IRUSR = 0x100;
    private const ushort S_IWUSR = 0x80;
    private const ushort S_IXUSR = 0x40;
    private const ushort S_IRGRP = 0x20;
    private const ushort S_IXGRP = 0x08;
    private const ushort S_IROTH = 0x04;
    private const ushort S_IXOTH = 0x01;

    private readonly ILinuxFuseBackend _adapter;
    private readonly E2eeFuseMountOptions _options;
    private readonly string[] _arguments;
    private readonly FuseOperationsNative _operations;
    private readonly List<Delegate> _delegates = [];
    private readonly IntPtr _library;
    private readonly IntPtr _operationsPointer;
    private readonly IntPtr _argvPointer;
    private readonly FuseMainRealDelegate _main;
    private Task<int>? _runTask;
    private int _disposed;

    public MacFuseNativeContext(ILinuxFuseBackend adapter, E2eeFuseMountOptions options)
    {
        _adapter = adapter;
        _options = options;
        _arguments = BuildArguments(options);
        _library = LoadFuseLibrary();
        try
        {
            _operations = CreateOperations();
            _operationsPointer = Marshal.AllocHGlobal(Marshal.SizeOf<FuseOperationsNative>());
            Marshal.StructureToPtr(_operations, _operationsPointer, false);

            _argvPointer = Marshal.AllocHGlobal(IntPtr.Size * _arguments.Length);
            for (int i = 0; i < _arguments.Length; i++)
            {
                IntPtr value = Marshal.StringToCoTaskMemUTF8(_arguments[i]);
                Marshal.WriteIntPtr(_argvPointer, i * IntPtr.Size, value);
            }

            IntPtr entry = NativeLibrary.GetExport(_library, "fuse_main_real");
            _main = Marshal.GetDelegateForFunctionPointer<FuseMainRealDelegate>(entry);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (_runTask is not null) throw new InvalidOperationException("macFUSE処理は既に開始されています。");
        _runTask = Task.Run(() => _main(_arguments.Length, _argvPointer, _operationsPointer,
            (nuint)Marshal.SizeOf<FuseOperationsNative>(), IntPtr.Zero));
    }

    public async Task UnmountAsync(CancellationToken ct)
    {
        if (_runTask is null) return;
        if (!_runTask.IsCompleted)
        {
            await RunUnmountCommandAsync(_options.MountPoint, ct);
        }
        await _runTask.WaitAsync(ct);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (_runTask is { IsCompleted: false })
        {
            try { RunUnmountCommandAsync(_options.MountPoint, CancellationToken.None).GetAwaiter().GetResult(); }
            catch { }
            try { _runTask.GetAwaiter().GetResult(); }
            catch { }
        }

        if (_argvPointer != IntPtr.Zero)
        {
            for (int i = 0; i < _arguments.Length; i++)
            {
                IntPtr value = Marshal.ReadIntPtr(_argvPointer, i * IntPtr.Size);
                if (value != IntPtr.Zero) Marshal.FreeCoTaskMem(value);
            }
            Marshal.FreeHGlobal(_argvPointer);
        }
        if (_operationsPointer != IntPtr.Zero) Marshal.FreeHGlobal(_operationsPointer);
        if (_library != IntPtr.Zero) NativeLibrary.Free(_library);
        _delegates.Clear();
    }

    private FuseOperationsNative CreateOperations()
    {
        var result = new FuseOperationsNative
        {
            getattr = Keep<GetAttrDelegate>(GetAttr),
            readlink = Keep<ReadLinkDelegate>(ReadLink),
            mkdir = Keep<MkdirDelegate>(MkDir),
            unlink = Keep<UnaryPathDelegate>(Unlink),
            rmdir = Keep<UnaryPathDelegate>(RmDir),
            symlink = Keep<SymlinkDelegate>(SymLink),
            rename = Keep<RenameDelegate>(Rename),
            link = Keep<LinkDelegate>(Link),
            open = Keep<OpenDelegate>(Open),
            read = Keep<ReadDelegate>(Read),
            write = Keep<WriteDelegate>(Write),
            flush = Keep<FlushDelegate>(Flush),
            release = Keep<FlushDelegate>(Release),
            fsync = Keep<FsyncDelegate>(Fsync),
            opendir = Keep<FlushDelegate>(OpenDir),
            readdir = Keep<ReadDirDelegate>(ReadDir),
            releasedir = Keep<FlushDelegate>(ReleaseDir),
            fsyncdir = Keep<FsyncDelegate>(FsyncDir),
            statfs = Keep<StatFsDelegate>(StatFs),
            access = Keep<AccessDelegate>(Access),
            create = Keep<CreateDelegate>(Create),
            truncate = Keep<TruncateDelegate>(Truncate),
            destroy = Keep<DestroyDelegate>(Destroy)
        };
        return result;
    }

    private IntPtr Keep<T>(T callback) where T : Delegate
    {
        _delegates.Add(callback);
        return Marshal.GetFunctionPointerForDelegate(callback);
    }

    private int GetAttr(IntPtr path, IntPtr stat, IntPtr fileInfo)
        => Result(() =>
        {
            WriteStat(stat, Wait(_adapter.GetAttrAsync(PathOf(path))));
            return 0;
        });

    private int ReadLink(IntPtr path, IntPtr buffer, nuint size)
        => -ENOTSUP;

    private int MkDir(IntPtr path, uint mode)
        => Result(() =>
        {
            Wait(_adapter.MkdirAsync(PathOf(path)));
            return 0;
        });

    private int Unlink(IntPtr path)
        => Result(() =>
        {
            Wait(_adapter.UnlinkAsync(PathOf(path)));
            return 0;
        });

    private int RmDir(IntPtr path)
        => Result(() =>
        {
            Wait(_adapter.RmdirAsync(PathOf(path)));
            return 0;
        });

    private int SymLink(IntPtr from, IntPtr to) => -ENOTSUP;
    private int Link(IntPtr from, IntPtr to) => -ENOTSUP;

    private int Rename(IntPtr from, IntPtr to, uint flags)
        => Result(() =>
        {
            if ((flags & 2) != 0) return -ENOTSUP; // RENAME_EXCHANGE
            bool replace = (flags & 1) == 0; // RENAME_NOREPLACE
            if (!replace && Wait(_adapter.GetAttrAsync(PathOf(to))) is not null)
                return -EEXIST;
            Wait(_adapter.RenameAsync(PathOf(from), PathOf(to), replace));
            return 0;
        });

    private int Open(IntPtr path, IntPtr fileInfo)
        => Result(() =>
        {
            int flags = ReadFlags(fileInfo);
            bool write = (flags & 3) is O_WRONLY or O_RDWR;
            bool create = (flags & O_CREAT) != 0;
            bool truncate = (flags & O_TRUNC) != 0;
            if (create && (flags & O_EXCL) != 0 && Wait(_adapter.GetAttrAsync(PathOf(path))) is not null)
                return -EEXIST;
            ulong handle = Wait(_adapter.OpenAsync(PathOf(path), write, create, truncate));
            WriteHandle(fileInfo, handle);
            return 0;
        });

    private int Read(IntPtr path, IntPtr buffer, nuint size, long offset, IntPtr fileInfo)
        => Result(() =>
        {
            if (size > int.MaxValue || offset < 0) return -EINVAL;
            ulong handle = ReadHandle(fileInfo);
            byte[] data = new byte[(int)size];
            try
            {
                int count = Wait(_adapter.ReadAsync(handle, data, offset));
                if (count > 0) Marshal.Copy(data, 0, buffer, count);
                return count;
            }
            finally { CryptographicOperations.ZeroMemory(data); }
        });

    private int Write(IntPtr path, IntPtr buffer, nuint size, long offset, IntPtr fileInfo)
        => Result(() =>
        {
            if (size > int.MaxValue || offset < 0) return -EINVAL;
            ulong handle = ReadHandle(fileInfo);
            byte[] data = new byte[(int)size];
            try
            {
                if (data.Length > 0) Marshal.Copy(buffer, data, 0, data.Length);
                Wait(_adapter.WriteAsync(handle, data, offset));
                return data.Length;
            }
            finally { CryptographicOperations.ZeroMemory(data); }
        });

    private int Flush(IntPtr path, IntPtr fileInfo)
        => Result(() =>
        {
            Wait(_adapter.FlushAsync(ReadHandle(fileInfo)));
            return 0;
        });

    private int Release(IntPtr path, IntPtr fileInfo)
        => Result(() =>
        {
            ulong handle = ReadHandle(fileInfo);
            if (handle != 0) Wait(_adapter.ReleaseAsync(handle));
            WriteHandle(fileInfo, 0);
            return 0;
        });

    private int Fsync(IntPtr path, int datasync, IntPtr fileInfo)
        => Result(() =>
        {
            Wait(_adapter.FsyncAsync(ReadHandle(fileInfo)));
            return 0;
        });

    private int OpenDir(IntPtr path, IntPtr fileInfo)
        => Result(() =>
        {
            if (!Wait(_adapter.GetAttrAsync(PathOf(path))).IsDirectory) return -ENOTDIR;
            return 0;
        });

    private int ReadDir(IntPtr path, IntPtr buffer, IntPtr fillerPointer, long offset, IntPtr fileInfo,
        int flags)
        => Result(() =>
        {
            string directory = PathOf(path);
            E2eeFuseStat current = Wait(_adapter.GetAttrAsync(directory));
            if (!current.IsDirectory) return -ENOTDIR;
            var entries = new List<(string Name, E2eeFuseStat Stat)>
            {
                (".", current),
                ("..", Wait(_adapter.GetAttrAsync(ParentPath(directory))))
            };
            foreach (E2eeFuseDirectoryEntry entry in Wait(_adapter.ReadDirAsync(directory)))
            {
                entries.Add((entry.Name, new E2eeFuseStat(Combine(directory, entry.Name),
                    entry.IsDirectory, entry.Length, entry.CreatedAt, entry.ModifiedAt, 0)));
            }

            if (offset < 0 || offset > entries.Count) return -EINVAL;
            var filler = Marshal.GetDelegateForFunctionPointer<FillerDelegate>(fillerPointer);
            for (int index = (int)offset; index < entries.Count; index++)
            {
                IntPtr nativeStat = Marshal.AllocHGlobal(144);
                IntPtr nativeName = Marshal.StringToCoTaskMemUTF8(entries[index].Name);
                try
                {
                    WriteStat(nativeStat, entries[index].Stat);
                    int accepted = filler(buffer, nativeName, nativeStat, index + 1, 0);
                    if (accepted != 0) break;
                }
                finally
                {
                    // The native filler copies the name synchronously.
                    Marshal.FreeCoTaskMem(nativeName);
                    Marshal.FreeHGlobal(nativeStat);
                }
            }
            return 0;
        });

    private int ReleaseDir(IntPtr path, IntPtr fileInfo) => 0;

    private int FsyncDir(IntPtr path, int datasync, IntPtr fileInfo) => 0;

    private int StatFs(IntPtr path, IntPtr stat)
        => Result(() =>
        {
            Zero(stat, 128);
            Marshal.WriteInt64(stat, 0, 4096);
            Marshal.WriteInt64(stat, 8, 4096);
            Marshal.WriteInt64(stat, 16, 1_000_000_000);
            Marshal.WriteInt64(stat, 24, 1_000_000_000);
            Marshal.WriteInt64(stat, 32, 1_000_000_000);
            Marshal.WriteInt64(stat, 80, 255);
            return 0;
        });

    private int Access(IntPtr path, int mode)
        => Result(() =>
        {
            _ = Wait(_adapter.GetAttrAsync(PathOf(path)));
            if ((mode & 2) != 0 && _options.ReadOnly) return -EROFS;
            return 0;
        });

    private int Create(IntPtr path, uint mode, IntPtr fileInfo)
        => Result(() =>
        {
            int flags = ReadFlags(fileInfo);
            if ((flags & O_EXCL) != 0 && Wait(_adapter.GetAttrAsync(PathOf(path))) is not null)
                return -EEXIST;
            ulong handle = Wait(_adapter.OpenAsync(PathOf(path), write: true, create: true,
                truncate: (flags & O_TRUNC) != 0));
            WriteHandle(fileInfo, handle);
            return 0;
        });

    private int Truncate(IntPtr path, long length, IntPtr fileInfo)
        => Result(() =>
        {
            if (length < 0) return -EINVAL;
            ulong handle = Wait(_adapter.OpenAsync(PathOf(path), write: true, create: false, truncate: false));
            try
            {
                Wait(_adapter.TruncateAsync(handle, length));
                return 0;
            }
            finally { Wait(_adapter.ReleaseAsync(handle)); }
        });

    private void Destroy(IntPtr privateData)
    {
        // Open handles are released by the kernel before destroy. Adapter
        // disposal is owned by the caller that created the mount.
    }

    private static string PathOf(IntPtr path)
        => Marshal.PtrToStringUTF8(path) ?? string.Empty;

    private static string ParentPath(string path)
    {
        string normalized = path.Trim('/');
        int index = normalized.LastIndexOf('/');
        return index < 0 ? string.Empty : normalized[..index];
    }

    private static string Combine(string parent, string name)
        => parent.Trim('/').Length == 0 ? name : $"{parent.Trim('/')}/{name}";

    private static int ReadFlags(IntPtr fileInfo)
        => Marshal.PtrToStructure<FuseFileInfoNative>(fileInfo).flags;

    private static ulong ReadHandle(IntPtr fileInfo)
        => Marshal.PtrToStructure<FuseFileInfoNative>(fileInfo).fh;

    private static void WriteHandle(IntPtr fileInfo, ulong value)
    {
        FuseFileInfoNative native = Marshal.PtrToStructure<FuseFileInfoNative>(fileInfo);
        native.fh = value;
        Marshal.StructureToPtr(native, fileInfo, false);
    }

    private static void WriteStat(IntPtr destination, E2eeFuseStat stat)
    {
        Zero(destination, 144);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset created = stat.CreatedAt == DateTimeOffset.MinValue ? now : stat.CreatedAt;
        DateTimeOffset modified = stat.ModifiedAt == DateTimeOffset.MinValue ? now : stat.ModifiedAt;
        ushort mode = stat.IsDirectory
            ? (ushort)(S_IFDIR | S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH)
            : (ushort)(S_IFREG | S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        Marshal.WriteInt16(destination, 4, unchecked((short)mode));
        Marshal.WriteInt16(destination, 6, (short)(stat.IsDirectory ? 2 : 1));
        Marshal.WriteInt64(destination, 96, stat.Length);
        WriteTime(destination, 32, modified);
        WriteTime(destination, 48, modified);
        WriteTime(destination, 64, modified);
        WriteTime(destination, 80, created);
        Marshal.WriteInt64(destination, 104, Math.Max(1, (stat.Length + 511) / 512));
        Marshal.WriteInt32(destination, 112, 4096);
    }

    private static void WriteTime(IntPtr destination, int offset, DateTimeOffset value)
    {
        Marshal.WriteInt64(destination, offset, value.ToUnixTimeSeconds());
        Marshal.WriteInt64(destination, offset + 8, (value.Ticks % TimeSpan.TicksPerSecond) * 100);
    }

    private static void Zero(IntPtr destination, int length)
        => Marshal.Copy(new byte[length], 0, destination, length);

    private static int Result(Func<int> callback)
    {
        try { return callback(); }
        catch (Exception exception) { return Error(exception); }
    }

    private static int Error(Exception exception)
        => exception switch
        {
            FileNotFoundException or DirectoryNotFoundException => -ENOENT,
            UnauthorizedAccessException => -EACCES,
            ArgumentException or ArgumentOutOfRangeException => -EINVAL,
            E2eeIntegrityException => -EIO,
            E2eeConflictException => -EIO,
            ObjectDisposedException => -EIO,
            _ => -EIO
        };

    private static T Wait<T>(Task<T> task) => task.GetAwaiter().GetResult();
    private static void Wait(Task task) => task.GetAwaiter().GetResult();

    private static string[] BuildArguments(E2eeFuseMountOptions options)
    {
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
        return arguments.ToArray();
    }

    internal static bool HasKnownRuntimeFiles()
        => Directory.Exists("/Library/Filesystems/macfuse.fs")
            && (File.Exists("/Library/Filesystems/macfuse.fs/Contents/Resources/lib/libfuse3.dylib")
                || File.Exists("/opt/homebrew/lib/libfuse3.dylib") || File.Exists("/usr/local/lib/libfuse3.dylib"));

    private static IntPtr LoadFuseLibrary()
    {
        string[] candidates =
        [
            "fuse3",
            "libfuse3.dylib",
            "/Library/Filesystems/macfuse.fs/Contents/Resources/lib/libfuse3.dylib",
            "/opt/homebrew/lib/libfuse3.dylib",
            "/usr/local/lib/libfuse3.dylib"
        ];
        foreach (string candidate in candidates)
            if (NativeLibrary.TryLoad(candidate, out IntPtr handle)) return handle;
        throw new DllNotFoundException("macFUSEのlibfuse3.dylibが見つかりません。");
    }

    private static async Task RunUnmountCommandAsync(string mountPoint, CancellationToken ct)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "/sbin/umount",
                UseShellExecute = false,
                CreateNoWindow = true,
            }
        };
        process.StartInfo.ArgumentList.Add(mountPoint);
        if (!process.Start()) throw new InvalidOperationException("macFUSEをアンマウントできません。");
        await process.WaitForExitAsync(ct);
        if (process.ExitCode != 0)
            throw new IOException($"macFUSEのアンマウントに失敗しました (exit={process.ExitCode})。");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FuseOperationsNative
    {
        // Keep this order identical to struct fuse_operations in fuse.h.
        public IntPtr getattr, readlink, mknod, mkdir, unlink, rmdir, symlink, rename, link;
        public IntPtr chmod, chown, truncate, open, read, write, statfs, flush, release, fsync;
        public IntPtr setxattr, getxattr, listxattr, removexattr;
        public IntPtr opendir, readdir, releasedir, fsyncdir, init, destroy;
        public IntPtr access, create, @lock, utimens, bmap, ioctl, poll, write_buf, read_buf;
        public IntPtr flock, fallocate, copy_file_range, lseek;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FuseFileInfoNative
    {
        public int flags;
        public uint optionBits;
        public ulong fh;
        public ulong lock_owner;
        public uint poll_events;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FuseMainRealDelegate(int argc, IntPtr argv, IntPtr operations,
        nuint operationsSize, IntPtr userData);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int GetAttrDelegate(IntPtr path, IntPtr stat, IntPtr fileInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ReadLinkDelegate(IntPtr path, IntPtr buffer, nuint size);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int MkdirDelegate(IntPtr path, uint mode);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int UnaryPathDelegate(IntPtr path);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SymlinkDelegate(IntPtr from, IntPtr to);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int LinkDelegate(IntPtr from, IntPtr to);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int RenameDelegate(IntPtr from, IntPtr to, uint flags);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int OpenDelegate(IntPtr path, IntPtr fileInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ReadDelegate(IntPtr path, IntPtr buffer, nuint size, long offset, IntPtr fileInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int WriteDelegate(IntPtr path, IntPtr buffer, nuint size, long offset, IntPtr fileInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FlushDelegate(IntPtr path, IntPtr fileInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FsyncDelegate(IntPtr path, int datasync, IntPtr fileInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ReadDirDelegate(IntPtr path, IntPtr buffer, IntPtr filler, long offset, IntPtr fileInfo, int flags);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int StatFsDelegate(IntPtr path, IntPtr stat);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int AccessDelegate(IntPtr path, int mode);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int CreateDelegate(IntPtr path, uint mode, IntPtr fileInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int TruncateDelegate(IntPtr path, long length, IntPtr fileInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void DestroyDelegate(IntPtr privateData);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FillerDelegate(IntPtr buffer, IntPtr name, IntPtr stat, long offset, int flags);
}
