using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

internal interface IV8FuseRandomWriteHandle : IAsyncDisposable
{
    V8PinnedReadScope Target { get; }
    long Length { get; }
    Task WriteAsync(ReadOnlyMemory<byte> source, long offset, CancellationToken ct = default);
    Task AppendAsync(ReadOnlyMemory<byte> source, CancellationToken ct = default);
    Task SetLengthAsync(long length, CancellationToken ct = default);
    Task<int> ReadAsync(Memory<byte> target, long offset, CancellationToken ct = default);
    Task<V8PinnedReadScope> FsyncAsync(CancellationToken ct = default);
}

/// <summary>Same OS handle, different independently verified private generation
/// sessions. Only a positively acknowledged publication permits a rebase.
/// Cancellation or ambiguous publication stays with the original frozen task;
/// a fresh operation ID is never allocated to retry an uncertain result.</summary>
internal sealed class V8FuseConsecutiveRandomHandle : IV8FuseRandomWriteHandle
{
    private V8FuseRandomWriteSession _current;
    private readonly Func<V8PinnedReadScope, long, CancellationToken, Task<V8FuseRandomWriteSession>> _reopen;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _stop;
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private V8PinnedReadScope? _confirmed;
    private int _disposed;

    internal V8FuseConsecutiveRandomHandle(V8FuseRandomWriteSession initial,
        Func<V8PinnedReadScope, long, CancellationToken, Task<V8FuseRandomWriteSession>> reopen, CancellationToken login)
    {
        ArgumentNullException.ThrowIfNull(initial);
        ArgumentNullException.ThrowIfNull(reopen);
        if (!login.CanBeCanceled) throw new ArgumentException("A live login is required.");
        _current = initial;
        _reopen = reopen;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(login);
    }

    public V8PinnedReadScope Target => Volatile.Read(ref _current).Target;
    public long Length => Volatile.Read(ref _current).Length;
    internal int RetainedDirtyBytes => Volatile.Read(ref _current).RetainedDirtyBytes;

    public Task WriteAsync(ReadOnlyMemory<byte> source, long offset, CancellationToken ct = default)
        => WithSessionAsync(async token => { await RebaseAsync(token); await _current.WriteAsync(source, offset, token); return 0; }, ct);

    public Task AppendAsync(ReadOnlyMemory<byte> source, CancellationToken ct = default)
        => WithSessionAsync(async token => { await RebaseAsync(token); await _current.AppendAsync(source, token); return 0; }, ct);

    public Task SetLengthAsync(long length, CancellationToken ct = default)
        => WithSessionAsync(async token => { await RebaseAsync(token); await _current.SetLengthAsync(length, token); return 0; }, ct);

    public Task<int> ReadAsync(Memory<byte> target, long offset, CancellationToken ct = default)
        => WithSessionAsync(async token => { await RebaseAsync(token); return await _current.ReadAsync(target, offset, token); }, ct);

    public Task<V8PinnedReadScope> FsyncAsync(CancellationToken ct = default)
        => WithSessionAsync(async token =>
        {
            if (_confirmed is { } confirmed) return confirmed;
            var result = await _current.FsyncAsync(token);
            if (result == _current.Target) _confirmed = result;
            else if (result != new V8PinnedReadScope(_current.Target.File, _current.Target.ContentGeneration - 1))
                throw new InvalidDataException("Unexpected private differential fsync confirmation.");
            return result;
        }, ct);

    private async Task RebaseAsync(CancellationToken ct)
    {
        if (_confirmed is not { } prior) return;
        long length = _current.Length;
        var next = await _reopen(prior, length, ct);
        try
        {
            ct.ThrowIfCancellationRequested();
            if (next.Target.File != prior.File || next.Target.ContentGeneration != prior.ContentGeneration + 1
                || next.Length != length)
                throw new InvalidDataException("The verified consecutive differential baseline changed.");
        }
        catch { await next.DisposeAsync(); throw; }
        var old = _current;
        Volatile.Write(ref _current, next);
        _confirmed = null;
        await old.DisposeAsync();
    }

    private async Task<T> WithSessionAsync<T>(Func<CancellationToken, Task<T>> action, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _stop.Token);
        await _gate.WaitAsync(linked.Token);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            linked.Token.ThrowIfCancellationRequested();
            return await action(linked.Token);
        }
        finally { _gate.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) { await _closed.Task; return; }
        try
        {
            // Cancel the caller's wait, not the underlying explicitly
            // authorized publication. The generation session owns that task
            // and drains it during disposal.
            _stop.Cancel();
            await _gate.WaitAsync();
            try { await _current.DisposeAsync(); }
            finally { _gate.Release(); }
        }
        finally { _stop.Dispose(); _closed.TrySetResult(); }
    }
}
