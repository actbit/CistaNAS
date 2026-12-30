using System.Runtime.InteropServices;

namespace CistaNAS.FileSystem.Fuse;

// Own the copied native callback table and its library handle. No application
// mount path can reach this qualification class; real attach/teardown requires
// native Mac qualification before an activation path is added.
internal sealed class V8MacFuse54NativeQualification : IDisposable
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint CreateDelegate(in V8MacFuse54Callbacks.Table table, nuint size);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int QualifyDelegate(nint session, [MarshalAs(UnmanagedType.LPUTF8Str)] string vendor,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string framework);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void StopDelegate(nint session);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FreeDelegate(nint session);

    private readonly object _gate = new();
    private readonly V8MacFuse54Callbacks _callbacks;
    private readonly QualifyDelegate _qualify;
    private readonly StopDelegate _stop;
    private readonly FreeDelegate _free;
    private nint _library, _session;
    private bool _stopped;

    internal V8MacFuse54NativeQualification(string bridgePath, V8MacFuse54Callbacks callbacks)
    {
        if (!OperatingSystem.IsMacOS() || !Path.IsPathFullyQualified(bridgePath) ||
            new FileInfo(bridgePath) is not { Exists: true, LinkTarget: null })
            throw new PlatformNotSupportedException("An exact temporary Darwin qualification artifact is required.");
        _callbacks = callbacks ?? throw new ArgumentNullException(nameof(callbacks));
        nint lib = NativeLibrary.Load(bridgePath);
        try
        {
            var create = Export<CreateDelegate>(lib, "cistanas_mac54_create");
            _qualify = Export<QualifyDelegate>(lib, "cistanas_mac54_qualify");
            _stop = Export<StopDelegate>(lib, "cistanas_mac54_stop");
            _free = Export<FreeDelegate>(lib, "cistanas_mac54_free");
            var table = callbacks.NativeTable;
            _session = create(in table, (nuint)Marshal.SizeOf<V8MacFuse54Callbacks.Table>());
            if (_session == 0) throw new InvalidDataException("Native macFUSE callback table rejected.");
            _library = lib;
        }
        catch { NativeLibrary.Free(lib); throw; }
    }

    private static T Export<T>(nint lib, string name) where T : Delegate =>
        Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(lib, name));

    internal void Verify(string exactVendorPath, string exactFrameworkPath)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_session == 0, this);
            if (_stopped || !Path.IsPathFullyQualified(exactVendorPath) ||
                new FileInfo(exactVendorPath) is not { Exists: true, LinkTarget: null } ||
                !Path.IsPathFullyQualified(exactFrameworkPath) ||
                new FileInfo(exactFrameworkPath) is not { Exists: true, LinkTarget: null })
                throw new InvalidOperationException("A live qualification table and exact vendor paths are required.");
            int result = _qualify(_session, exactVendorPath, exactFrameworkPath);
            if (result != 0 || _callbacks.Ready.IsCompleted)
                throw new InvalidDataException($"Native macFUSE non-mount qualification failed (status {result}).");
            GC.KeepAlive(_callbacks);
        }
    }

    internal void Stop()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_session == 0, this);
            if (!_stopped) { _stop(_session); _stopped = true; }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_session == 0) return;
            if (!_stopped) { _stop(_session); _stopped = true; }
            if (_free(_session) != 0)
                throw new IOException("Native macFUSE qualification lifetime has not ended.");
            _session = 0;
            NativeLibrary.Free(_library);
            _library = 0;
            GC.KeepAlive(_callbacks);
        }
    }
}
