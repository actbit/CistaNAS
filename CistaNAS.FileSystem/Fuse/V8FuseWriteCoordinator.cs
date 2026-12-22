using System.Security.Cryptography;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>One bounded volatile direct-I/O handle for an isolated V8 owner write.
/// No path lookup, durable local spool, mount registration or close-time publish.</summary>
internal sealed class V8FuseWriteCoordinator : IAsyncDisposable
{
    internal delegate Task<Func<CancellationToken, Task<long>>> FreezeSave(
        ReadOnlyMemory<byte> image, long expectedGeneration, Guid saveId, CancellationToken cancellation);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _lifetime;
    private readonly CancellationToken _token;
    private readonly CancellationTokenRegistration _clearOnEnd;
    private readonly FreezeSave _freeze;
    private readonly byte[] _buffer;
    private long _generation;
    private int _length;
    private bool _dirty;
    private Func<CancellationToken, Task<long>>? _pending;
    private int _closed;

    internal V8FuseWriteCoordinator(int capacity, ReadOnlyMemory<byte> verifiedInitial,
        long initialGeneration, CancellationToken loginLifetime, FreezeSave freeze)
    {
        if (capacity < 1 || capacity > V8FuseOwnerWriteBinding.MaxPlaintextBytes
            || verifiedInitial.Length > capacity || initialGeneration is < 0 or long.MaxValue
            || (initialGeneration == 0 && !verifiedInitial.IsEmpty) || !loginLifetime.CanBeCanceled)
            throw new ArgumentException("A bounded file and cancellable owner login are required.");
        ArgumentNullException.ThrowIfNull(freeze);
        loginLifetime.ThrowIfCancellationRequested();
        _buffer = new byte[capacity];
        try
        {
            verifiedInitial.CopyTo(_buffer);
            _length = verifiedInitial.Length;
            _generation = initialGeneration;
            _dirty = initialGeneration == 0;
            _freeze = freeze;
            _lifetime = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime);
            _token = _lifetime.Token;
            _clearOnEnd = _token.Register(ClearIfIdle);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(_buffer);
            throw;
        }
    }

    internal Task<int> GetLengthAsync(CancellationToken ct = default)
        => RunAsync(_ => Task.FromResult(_length), ct);

    internal Task<int> ReadAsync(Memory<byte> target, long offset, CancellationToken ct = default)
        => RunAsync(_ =>
        {
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            if (offset >= _length) return Task.FromResult(0);
            int count = Math.Min(target.Length, _length - (int)offset);
            _buffer.AsMemory((int)offset, count).CopyTo(target);
            return Task.FromResult(count);
        }, ct);

    internal Task WriteAsync(ReadOnlyMemory<byte> source, long offset, CancellationToken ct = default)
        => RunAsync(_ =>
        {
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            RequireMutable();
            if (source.IsEmpty) return Task.FromResult(0);
            if (offset > _buffer.Length - source.Length) throw new V8FuseWriteLimitException();
            // The unused tail is always zero. Extending through a hole cannot expose discarded bytes.
            source.CopyTo(_buffer.AsMemory((int)offset, source.Length));
            _length = Math.Max(_length, checked((int)offset + source.Length));
            _dirty = true;
            return Task.FromResult(0);
        }, ct);

    internal Task SetLengthAsync(long length, CancellationToken ct = default)
        => RunAsync(_ =>
        {
            ArgumentOutOfRangeException.ThrowIfNegative(length);
            RequireMutable();
            if (length > _buffer.Length) throw new V8FuseWriteLimitException();
            if (length == _length) return Task.FromResult(0);
            if (length < _length)
                CryptographicOperations.ZeroMemory(_buffer.AsSpan((int)length, _length - (int)length));
            _length = (int)length;
            _dirty = true;
            return Task.FromResult(0);
        }, ct);

    internal Task<long> FlushAsync(CancellationToken ct = default)
        => RunAsync(async stop =>
        {
            if (!_dirty) return _generation;
            if (_generation == long.MaxValue) throw new IOException("V8 generation exhausted.");
            if (_length == 0)
                throw new NotSupportedException("The current bounded V8 write protocol cannot publish an empty file.");

            // The factory performs local preparation only. After publication might have
            // started, keep the frozen operation and forbid mutation until it is confirmed.
            _pending ??= await _freeze(_buffer.AsMemory(0, _length), _generation, Guid.NewGuid(), stop);
            stop.ThrowIfCancellationRequested();
            long published = await _pending(stop);
            stop.ThrowIfCancellationRequested();
            if (published != _generation + 1)
                throw new InvalidDataException("The V8 receipt did not confirm the exact next generation.");
            _pending = null;
            _generation = published;
            _dirty = false;
            return published;
        }, ct);

    private void RequireMutable()
    {
        if (_pending is not null)
            throw new IOException("The previous V8 save still needs confirmation. Flush the same handle again.");
    }

    private async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> action, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_token, ct);
        await _gate.WaitAsync(stop.Token);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
            stop.Token.ThrowIfCancellationRequested();
            return await action(stop.Token);
        }
        finally
        {
            // Release then try wiping: cancellation between a check and Release must
            // not strand the clear callback while the gate is still owned.
            _gate.Release();
            if (_token.IsCancellationRequested) ClearIfIdle();
        }
    }

    private void ClearIfIdle()
    {
        if (!_gate.Wait(0)) return;
        try { Clear(); }
        finally { _gate.Release(); }
    }

    private void Clear()
    {
        CryptographicOperations.ZeroMemory(_buffer);
        _length = 0;
        _pending = null;
        _dirty = false;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try
        {
            _lifetime.Cancel();
            await _gate.WaitAsync();
            try { Clear(); }
            finally { _gate.Release(); }
        }
        finally
        {
            _clearOnEnd.Dispose();
            _lifetime.Dispose();
        }
        // No upload or implicit Flush from FUSE Release.
    }
}

internal sealed class V8FuseWriteLimitException() : IOException("The bounded V8 FUSE write exceeds the RAM limit.");
