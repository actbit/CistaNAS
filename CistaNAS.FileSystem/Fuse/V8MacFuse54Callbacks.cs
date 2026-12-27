using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

// Stable callback surface consumed by v8_macfuse54_bridge.c. It does not
// allocate a native mount; a qualified session must own this instance until
// the native worker and all callbacks have completely stopped.
internal sealed class V8MacFuse54Callbacks
{
    internal const uint Abi = 1;
    private const int MaxIo = 1024 * 1024;
    private const uint ReadFlag = 1, WriteFlag = 2, CreateFlag = 4, ExclusiveFlag = 8,
        TruncateFlag = 16, AppendFlag = 32;
    private enum Status { Ok, Io, NotFound, Exists, NotEmpty, TooLarge, NameTooLong,
        NotSupported, Conflict, IsDir, Access, Invalid, BadHandle }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Attr
    {
        internal long Size, CreatedSeconds, ModifiedSeconds;
        internal uint Directory, Reserved;
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct Table
    {
        internal uint Abi, Reserved;
        internal nint User, Getattr, Open, Read, Write, Flush, Fsync, Release, Truncate,
            Mkdir, Unlink, Rmdir, Rename, Readdir, Capacity, Ready;
    }
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int AttrCallback(nint user, nint path, ulong handle, out Attr attr);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int OpenCallback(nint user, nint path, uint mode, out ulong handle);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ReadCallback(nint user, ulong handle, nint buffer, uint length, long offset, out uint count);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int WriteCallback(nint user, ulong handle, nint buffer, uint length, long offset);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int HandleCallback(nint user, ulong handle);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int PathCallback(nint user, nint path);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int TruncateCallback(nint user, nint path, ulong handle, long length);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int RenameCallback(nint user, nint from, nint to, uint replace);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ReaddirCallback(nint user, nint path, long offset, nint emit, nint state);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int EmitCallback(nint state, nint name, in Attr attr, long next);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int CapacityCallback(nint user, out ulong total, out ulong available);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void ReadyCallback(nint user);

    private readonly List<Delegate> _kept = [];
    private readonly V8FuseNamedProjection _backend;
    private readonly Func<CancellationToken, Task<(ulong Total, ulong Available)>> _capacity;
    private readonly CancellationToken _stop;
    private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Task Ready => _ready.Task;
    internal Table NativeTable { get; }

    internal V8MacFuse54Callbacks(V8FuseNamedProjection backend,
        Func<CancellationToken, Task<(ulong Total, ulong Available)>> capacity, CancellationToken stop)
    {
        if (backend.Options.Platform != E2eeFusePlatform.MacFuse || backend.Options.ReadOnly ||
            backend.Options.AllowOther || backend.Options.CommitOnRelease || !stop.CanBeCanceled)
            throw new ArgumentException("An explicit verified Mac writable projection and lifetime are required.");
        _backend = backend;
        _capacity = capacity ?? throw new ArgumentNullException(nameof(capacity));
        _stop = stop;
        NativeTable = new()
        {
            Abi = Abi,
            Getattr = Keep<AttrCallback>(Getattr), Open = Keep<OpenCallback>(Open),
            Read = Keep<ReadCallback>(Read), Write = Keep<WriteCallback>(Write),
            Flush = Keep<HandleCallback>(Flush), Fsync = Keep<HandleCallback>(Fsync), Release = Keep<HandleCallback>(Release),
            Truncate = Keep<TruncateCallback>(Truncate),
            Mkdir = Keep<PathCallback>((_, p) => Guard(() => Wait(_backend.MkdirAsync(PathOf(p), _stop)))),
            Unlink = Keep<PathCallback>((_, p) => Guard(() => Wait(_backend.UnlinkAsync(PathOf(p), _stop)))),
            Rmdir = Keep<PathCallback>((_, p) => Guard(() => Wait(_backend.RmdirAsync(PathOf(p), _stop)))),
            Rename = Keep<RenameCallback>(Rename), Readdir = Keep<ReaddirCallback>(Readdir),
            Capacity = Keep<CapacityCallback>(Capacity), Ready = Keep<ReadyCallback>(_ => _ready.TrySetResult())
        };
    }

    private nint Keep<T>(T callback) where T : Delegate
    {
        _kept.Add(callback);
        return Marshal.GetFunctionPointerForDelegate(callback);
    }
    private static string PathOf(nint path) => Marshal.PtrToStringUTF8(path)
        ?? throw new ArgumentException("Missing native pathname.");
    private static T Wait<T>(Task<T> work) => work.GetAwaiter().GetResult();
    private static void Wait(Task work) => work.GetAwaiter().GetResult();
    private int Guard(Action action, bool checkStop = true)
    {
        try { if (checkStop) _stop.ThrowIfCancellationRequested(); action(); return 0; }
        catch (Exception ex) { return (int)Map(ex); }
    }
    private int WithHandle(ulong handle, Action action) =>
        handle == 0 ? (int)Status.BadHandle : Guard(action);
    private static Status Map(Exception ex) => ex switch
    {
        FileNotFoundException or DirectoryNotFoundException => Status.NotFound,
        E2eeFileExistsException => Status.Exists,
        E2eeDirectoryNotEmptyException => Status.NotEmpty,
        OrdinaryFuseLimitException or V8FuseWriteLimitException => Status.TooLarge,
        PathTooLongException => Status.NameTooLong,
        NotSupportedException => Status.NotSupported,
        HttpRequestException { StatusCode: System.Net.HttpStatusCode.PreconditionFailed } or E2eeConflictException => Status.Conflict,
        E2eePathIsDirectoryException => Status.IsDir,
        UnauthorizedAccessException => Status.Access,
        ArgumentException => Status.Invalid,
        _ => Status.Io
    };
    private static Attr ToAttr(E2eeFuseStat stat) => new()
    {
        Size = stat.Length, Directory = stat.IsDirectory ? 1u : 0u,
        CreatedSeconds = stat.CreatedAt.ToUnixTimeSeconds(), ModifiedSeconds = stat.ModifiedAt.ToUnixTimeSeconds()
    };

    internal int Getattr(nint user, nint path, ulong handle, out Attr attr)
    {
        Attr value = default;
        int result = Guard(() => value = ToAttr(handle != 0 ? _backend.GetOpenFileAttr(handle)
            : Wait(_backend.GetAttrAsync(PathOf(path), _stop))));
        attr = value;
        return result;
    }
    internal int Open(nint user, nint path, uint mode, out ulong handle)
    {
        ulong value = 0;
        int result = Guard(() =>
        {
            if ((mode & ~(ReadFlag | WriteFlag | CreateFlag | ExclusiveFlag | TruncateFlag | AppendFlag)) != 0 ||
                (mode & (ReadFlag | WriteFlag)) == 0 || ((mode & ExclusiveFlag) != 0 && (mode & CreateFlag) == 0))
                throw new ArgumentException("Invalid normalized access flags.");
            bool write = (mode & WriteFlag) != 0, create = (mode & CreateFlag) != 0,
                truncate = (mode & TruncateFlag) != 0, append = (mode & AppendFlag) != 0;
            if (!write && (create || truncate)) throw new UnauthorizedAccessException();
            string name = PathOf(path);
            value = create
                ? Wait(_backend.OpenCreatedAsync(name, truncate, (mode & ExclusiveFlag) != 0, append, _stop))
                : Wait(_backend.OpenExistingAsync(name, write, write && (mode & ReadFlag) == 0 && !append,
                    truncate, _stop, append));
        });
        handle = value;
        return result;
    }
    internal int Read(nint user, ulong handle, nint buffer, uint length, long offset, out uint count)
    {
        count = 0; uint value = 0;
        if (handle == 0) return (int)Status.BadHandle;
        if (length > MaxIo || offset < 0 || (length != 0 && buffer == 0)) return (int)Status.Invalid;
        int result = Guard(() =>
        {
            byte[] bytes = new byte[(int)length];
            try
            {
                int n = Wait(_backend.ReadAsync(handle, bytes, offset, _stop));
                if (n < 0 || n > bytes.Length) throw new InvalidDataException("Invalid read length.");
                if (n > 0) Marshal.Copy(bytes, 0, buffer, n);
                value = (uint)n;
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        });
        count = value;
        return result;
    }
    internal int Write(nint user, ulong handle, nint buffer, uint length, long offset)
    {
        if (handle == 0) return (int)Status.BadHandle;
        if (length > MaxIo || offset < 0 || (length != 0 && buffer == 0)) return (int)Status.Invalid;
        return Guard(() =>
        {
            byte[] bytes = new byte[(int)length];
            try
            {
                if (bytes.Length > 0) Marshal.Copy(buffer, bytes, 0, bytes.Length);
                Wait(_backend.WriteAsync(handle, bytes, offset, _stop));
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        });
    }
    internal int Flush(nint user, ulong handle) => WithHandle(handle, () => Wait(_backend.FlushAsync(handle, _stop)));
    internal int Fsync(nint user, ulong handle) => WithHandle(handle, () => Wait(_backend.FsyncAsync(handle, _stop)));
    internal int Release(nint user, ulong handle) =>
        handle == 0 ? 0 : Guard(() => Wait(_backend.ReleaseAsync(handle)), checkStop: false);
    internal int Truncate(nint user, nint path, ulong handle, long length) => Guard(() =>
    {
        if (length < 0) throw new ArgumentOutOfRangeException(nameof(length));
        if (handle != 0) { Wait(_backend.TruncateAsync(handle, length, _stop)); return; }
        ulong temporary = Wait(_backend.OpenExistingAsync(PathOf(path), write: true, writeOnly: false,
            truncate: false, ct: _stop));
        try { Wait(_backend.TruncateAsync(temporary, length, _stop)); Wait(_backend.FlushAsync(temporary, _stop)); }
        finally { Wait(_backend.ReleaseAsync(temporary)); }
    });
    internal int Rename(nint user, nint from, nint to, uint replace) => Guard(() =>
    {
        if (replace > 1) throw new ArgumentException("Invalid rename policy.");
        Wait(_backend.RenameAsync(PathOf(from), PathOf(to), replace != 0, _stop));
    });
    private int Readdir(nint user, nint path, long offset, nint emit, nint state) => Guard(() =>
    {
        if (offset < 0 || emit == 0) throw new ArgumentException("Invalid native directory enumeration.");
        string directory = PathOf(path);
        string normalized = directory.Trim('/');
        int split = normalized.LastIndexOf('/');
        string parent = split < 0 ? "/" : "/" + normalized[..split];
        var entries = new List<(string Name, Attr Attr)>
        {
            (".", ToAttr(Wait(_backend.GetAttrAsync(directory, _stop)))),
            ("..", ToAttr(Wait(_backend.GetAttrAsync(parent, _stop))))
        };
        foreach (var entry in Wait(_backend.ReadDirAsync(directory, _stop)))
            entries.Add((entry.Name, new Attr { Directory = entry.IsDirectory ? 1u : 0u,
                Size = entry.Length, CreatedSeconds = entry.CreatedAt.ToUnixTimeSeconds(),
                ModifiedSeconds = entry.ModifiedAt.ToUnixTimeSeconds() }));
        if (offset > entries.Count) throw new ArgumentException("Invalid directory cursor.");
        var fill = Marshal.GetDelegateForFunctionPointer<EmitCallback>(emit);
        for (int i = (int)offset; i < entries.Count; ++i)
        {
            var item = entries[i];
            nint name = Marshal.StringToCoTaskMemUTF8(item.Name);
            try
            {
                int result = fill(state, name, item.Attr, i + 1);
                if (result == 1) break; // Native output buffer full, resume by cookie.
                if (result != 0) throw new InvalidDataException("Invalid native directory entry.");
            }
            finally { Marshal.FreeCoTaskMem(name); }
        }
    });
    private int Capacity(nint user, out ulong total, out ulong available)
    {
        (ulong Total, ulong Available) value = default;
        int result = Guard(() =>
        {
            value = Wait(_capacity(_stop));
            if (value.Available > value.Total) throw new InvalidDataException("Invalid logical capacity.");
        });
        total = value.Total; available = value.Available;
        return result;
    }
}
