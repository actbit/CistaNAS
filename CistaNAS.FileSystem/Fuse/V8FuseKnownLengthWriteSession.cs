using System.Security.Cryptography;
using System.Threading.Channels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>Explicit known-length, forward-only replacement handle. The typed
/// save cannot observe EOF until a successful validation of explicit fsync.
/// Closing without fsync cancels the stream; it does not publish.</summary>
internal sealed class V8FuseKnownLengthWriteSession : IAsyncDisposable
{
    internal const int MaxWirePlainBytes = 16 * 1024 * 1024;
    private const int MaxWriteBytes = 1024 * 1024;
    private readonly Func<Stream, long, CancellationToken, Task<V8PinnedReadScope>> _publish;
    private readonly V8PinnedReadScope _target;
    private readonly long _maxLength;
    private readonly CancellationTokenSource _stop;
    private readonly CancellationToken _token;
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly SemaphoreSlim _serial = new(1, 1);
    private readonly Channel<byte[]> _queue = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(1)
    {
        SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait,
    });
    private Task<V8PinnedReadScope>? _worker;
    private long _length = -1, _written;
    // 0 = writing, 1 = explicit fsync authorized EOF, 2 = closing before fsync,
    // 3 = closing after fsync. Close must cancel backpressure before waiting for _serial.
    private int _state;

    internal V8FuseKnownLengthWriteSession(V8PinnedReadScope target,
        Func<Stream, long, CancellationToken, Task<V8PinnedReadScope>> publish, CancellationToken login,
        long maxLength = MaxWirePlainBytes)
    {
        if (target.ContentGeneration < 2 || !login.CanBeCanceled
            || maxLength is <= 0 or > V8SequentialReplacementHttp.MaxSupportedPlainLength)
            throw new ArgumentException("A live login and exact replacement target are required.");
        _target = target;
        _maxLength = maxLength;
        _publish = publish;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(login);
        _token = _stop.Token;
    }

    internal V8PinnedReadScope Target => _target;
    internal long DeclaredLength => Interlocked.Read(ref _length);

    internal async Task DeclareLengthAsync(long length, CancellationToken ct)
    {
        using var op = CancellationTokenSource.CreateLinkedTokenSource(ct, _token);
        await _serial.WaitAsync(op.Token);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _state) >= 2, this);
            if (_length == length && Volatile.Read(ref _state) == 0 && _written == 0) return;
            if (_length >= 0) throw new NotSupportedException("A declared sequential length is immutable.");
            if (length < 0 || length > _maxLength) throw new V8FuseWriteLimitException();
            Interlocked.Exchange(ref _length, length);
            _worker = PublishAsync();
        }
        finally { _serial.Release(); }
    }

    internal async Task WriteAsync(ReadOnlyMemory<byte> source, long offset, CancellationToken ct)
    {
        using var op = CancellationTokenSource.CreateLinkedTokenSource(ct, _token);
        await _serial.WaitAsync(op.Token);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _state) >= 2, this);
            if (_worker is { IsCompleted: true }) await _worker;
            if (_length < 0 || Volatile.Read(ref _state) != 0 || offset != _written || source.Length > MaxWriteBytes
                || source.Length > _length - _written)
                throw new NotSupportedException("Only declared-size sequential writes at the current offset are supported.");
            if (source.IsEmpty) return;
            byte[]? copied = source.ToArray();
            try
            {
                await _queue.Writer.WriteAsync(copied, op.Token);
                copied = null; // ownership has moved to the stream reader
                _written += source.Length;
            }
            finally { if (copied is not null) CryptographicOperations.ZeroMemory(copied); }
        }
        finally { _serial.Release(); }
    }

    internal async Task<V8PinnedReadScope> FsyncAsync(CancellationToken ct)
    {
        using var op = CancellationTokenSource.CreateLinkedTokenSource(ct, _token);
        await _serial.WaitAsync(op.Token);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _state) >= 2, this);
            if (_worker is null || _written != _length)
                throw new InvalidDataException("Cannot publish incomplete sequential bytes.");
            // Once fsync authorizes EOF, observe its outcome before allowing
            // another handle action. This cancellation does not start a save.
            // Atomically decide whether explicit fsync or Release won. If
            // Release won, the body cannot be completed as a normal EOF.
            int before = Interlocked.CompareExchange(ref _state, 1, 0);
            ObjectDisposedException.ThrowIf(before >= 2, this);
            if (before == 0) _queue.Writer.TryComplete();
            return await _worker.WaitAsync(op.Token);
        }
        finally { _serial.Release(); }
    }

    private async Task<V8PinnedReadScope> PublishAsync()
    {
        using var input = new QueueStream(_queue.Reader);
        try
        {
            var result = await _publish(input, _length, _token);
            if (result != _target) throw new InvalidDataException("The completed receipt did not pin the exact generation.");
            return result;
        }
        finally
        {
            // Unblock a local writer when the wire fails, then clear any body
            // which never reached the authorized stream reader.
            _queue.Writer.TryComplete();
            while (_queue.Reader.TryRead(out byte[]? abandoned)) CryptographicOperations.ZeroMemory(abandoned);
        }
    }

    public async ValueTask DisposeAsync()
    {
        int before;
        do
        {
            before = Volatile.Read(ref _state);
            if (before >= 2)
            {
                await _closed.Task;
                return;
            }
        }
        while (Interlocked.CompareExchange(ref _state, before + 2, before) != before);

        try
        {
            // A write may own _serial while waiting on the bounded queue and
            // the consumer may be awaiting the wire. Cancel that wait first,
            // but do not cancel an already authorized fsync merely on Release.
            try
            {
                if (before == 0) _stop.Cancel();
            }
            finally
            {
                await _serial.WaitAsync();
                try
                {
                    if (_worker is not null)
                    {
                        try { await _worker; }
                        catch (Exception) { } // The original write/fsync owns reported failures, not Release.
                    }
                    _queue.Writer.TryComplete();
                    while (_queue.Reader.TryRead(out byte[]? abandoned)) CryptographicOperations.ZeroMemory(abandoned);
                    _stop.Dispose();
                }
                finally { _serial.Release(); }
            }
        }
        finally { _closed.TrySetResult(); }
    }

    private sealed class QueueStream(ChannelReader<byte[]> reader) : Stream
    {
        private byte[]? _current;
        private int _offset;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            if (buffer.IsEmpty) return 0;
            if (_current is null)
            {
                while (!reader.TryRead(out _current))
                    if (!await reader.WaitToReadAsync(ct))
                    {
                        ct.ThrowIfCancellationRequested();
                        return 0;
                    }
                _offset = 0;
            }
            int count = Math.Min(buffer.Length, _current.Length - _offset);
            _current.AsMemory(_offset, count).CopyTo(buffer);
            _offset += count;
            if (_offset == _current.Length)
            {
                CryptographicOperations.ZeroMemory(_current);
                _current = null;
            }
            return count;
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing && _current is { } bytes)
            {
                CryptographicOperations.ZeroMemory(bytes);
                _current = null;
            }
            base.Dispose(disposing);
        }
    }
}
