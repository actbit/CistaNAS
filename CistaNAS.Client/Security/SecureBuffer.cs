using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace CistaNAS.Client.Security;

/// <summary>
/// 機密データ（暗号鍵等）の byte[] をページング退避から保護し、確実にゼロクリアする。
/// <para>GCHandle.Pinned と OS のメモリロックでページングをベストエフォートで防止する。
/// Dispose ではロック中にゼロクリアしてから解放する。</para>
/// </summary>
public sealed class SecureBuffer : IDisposable
{
    private byte[] _buffer;
    private GCHandle _handle;
    private bool _disposed;
    private readonly bool _locked;
    private IDisposable? _reservation;

    public SecureBuffer(byte[] data, IDisposable? reservation = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        _buffer = data;
        _reservation = reservation;
        _handle = GCHandle.Alloc(_buffer, GCHandleType.Pinned);
        // ページング退避防止。権限不足/上限で失敗しうるがベストエフォート（ゼロクリアは Dispose で確実）。
        if (_buffer.Length == 0) return;
        nint address = _handle.AddrOfPinnedObject();
        nuint size = (nuint)_buffer.Length;
        try
        {
            _locked = OperatingSystem.IsWindows() ? VirtualLock(address, size)
                : OperatingSystem.IsMacOS() ? MacMlock(address, size) == 0
                : OperatingSystem.IsLinux() && Mlock(address, size) == 0;
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
    }

    /// <summary>E2eeCrypto 等の byte[] 引数へ渡すための配列。ピン固定済みでアドレスは不変。</summary>
    public byte[] Buffer
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _buffer;
        }
    }

    public Span<byte> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _buffer;
        }
    }

    public int Length => _buffer.Length;

    internal IDisposable? TakeReservation() => Interlocked.Exchange(ref _reservation, null);

    public void Dispose()
    {
        if (_disposed) return;
        CryptographicOperations.ZeroMemory(_buffer);
        if (_locked)
        {
            if (OperatingSystem.IsWindows()) VirtualUnlock(_handle.AddrOfPinnedObject(), (nuint)_buffer.Length);
            else if (OperatingSystem.IsMacOS()) MacMunlock(_handle.AddrOfPinnedObject(), (nuint)_buffer.Length);
            else Munlock(_handle.AddrOfPinnedObject(), (nuint)_buffer.Length);
        }
        _handle.Free();
        _disposed = true;
        TakeReservation()?.Dispose();
    }

    [DllImport("/usr/lib/libSystem.B.dylib", EntryPoint = "mlock")]
    private static extern int MacMlock(nint address, nuint size);

    [DllImport("/usr/lib/libSystem.B.dylib", EntryPoint = "munlock")]
    private static extern int MacMunlock(nint address, nuint size);

    [DllImport("libc", EntryPoint = "mlock")]
    private static extern int Mlock(nint address, nuint size);

    [DllImport("libc", EntryPoint = "munlock")]
    private static extern int Munlock(nint address, nuint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualLock(IntPtr address, UIntPtr size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualUnlock(IntPtr address, UIntPtr size);
}
