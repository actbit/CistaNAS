using System.Buffers;
using System.Security.Cryptography;

namespace CistaNAS.Mobile.Core.Services;

/// <summary>読み取り位置を指定できるファイル内容。復号データはRAM内でだけ扱う。</summary>
public abstract class ReadOnlyFileContent : IDisposable
{
    public const int MaxReadBytes = 64 * 1024;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _lifetime;
    private readonly bool _stageUntilCurrent;
    private readonly object _publication = new();
    private int _disposed;
    private int _cleared;

    protected ReadOnlyFileContent(string name, long length, CancellationToken sessionCancellation)
        : this(name, length, sessionCancellation, stageUntilCurrent: false) { }

    protected ReadOnlyFileContent(string name, long length, CancellationToken sessionCancellation, bool stageUntilCurrent)
    {
        _stageUntilCurrent = stageUntilCurrent;
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        Name = name;
        Length = length;
        _lifetime = CancellationTokenSource.CreateLinkedTokenSource(sessionCancellation);
        Cancellation = _lifetime.Token;
    }

    public string Name { get; }
    public string MimeType => FileCategoryService.GetMimeType(Name);
    public long Length { get; }
    public CancellationToken Cancellation { get; }

    public async ValueTask<int> ReadAsync(long offset, Memory<byte> destination, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(Cancellation, ct);
        await _gate.WaitAsync(linked.Token).ConfigureAwait(false);
        int count = 0;
        byte[]? pending = null;
        try
        {
            linked.Token.ThrowIfCancellationRequested();
            if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(GetType().Name);
            count = (int)Math.Min(Math.Min(destination.Length, MaxReadBytes), Math.Max(0, Length - offset));
            if (count == 0) return 0;
            Memory<byte> target = _stageUntilCurrent
                ? (pending = ArrayPool<byte>.Shared.Rent(count)).AsMemory(0, count) : destination[..count];
            int read = await ReadCoreAsync(offset, target, linked.Token).ConfigureAwait(false);
            linked.Token.ThrowIfCancellationRequested();
            if (read != count) throw new EndOfStreamException("ファイルの読み取りが途中で終了しました。");
            if (pending is not null)
            {
                lock (_publication)
                {
                    linked.Token.ThrowIfCancellationRequested();
                    if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(GetType().Name);
                    target.CopyTo(destination);
                }
            }
            return read;
        }
        catch
        {
            if (!_stageUntilCurrent) CryptographicOperations.ZeroMemory(destination.Span[..count]);
            throw;
        }
        finally
        {
            if (pending is not null) ArrayPool<byte>.Shared.Return(pending, clearArray: true);
            if (Volatile.Read(ref _disposed) != 0) ClearOnce();
            _gate.Release();
        }
    }

    // Native media can request more than a single authenticated logical read.
    public async ValueTask<int> ReadNativeMediaAsync(long offset, Memory<byte> destination)
    {
        if (!_stageUntilCurrent) return await ReadAsync(offset, destination).ConfigureAwait(false);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        int expected = (int)Math.Min(destination.Length, Math.Max(0, Length - offset));
        int read = 0;
        try
        {
            do
            {
                int n = await ReadAsync(offset + read, destination.Slice(read, expected - read)).ConfigureAwait(false);
                if (n == 0 && read < expected) throw new EndOfStreamException();
                read += n;
            } while (read < expected);
            Cancellation.ThrowIfCancellationRequested();
            return read;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(destination.Span[..read]);
            throw;
        }
    }

    protected abstract ValueTask<int> ReadCoreAsync(long offset, Memory<byte> destination, CancellationToken ct);
    protected virtual void ClearBuffers() { }

    // An independently cancellable source can release its key immediately without waiting
    // for an outstanding provider read. Ordinary derived buffers still clear under the gate.
    protected virtual void CloseReadSource() { }

    public void Dispose()
    {
        lock (_publication)
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _lifetime.Cancel(); }
        finally
        {
            try { CloseReadSource(); }
            finally
            {
                // 401通知は読み取り処理の中から届くため、使用中のgateを待たない。
                // 使用中ならReadAsyncのfinallyが消去し、未使用ならここで消去する。
                if (_gate.Wait(0))
                {
                    try { ClearOnce(); }
                    finally { _gate.Release(); }
                }
                _lifetime.Dispose();
            }
        }
    }

    private void ClearOnce() { if (Interlocked.Exchange(ref _cleared, 1) == 0) ClearBuffers(); }
}
