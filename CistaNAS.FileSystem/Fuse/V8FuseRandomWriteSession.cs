using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Client.Api;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>Private exact-generation random-write handle over an authenticated baseline.
/// Only changed pages occupy retained RAM. A single explicit fsync freezes the
/// logical image and either streams it to the legacy sequential publisher or
/// reads only changed/geometry-affected plaintext chunks for differential staging.
/// No disk staging, implicit close publication, or retry with changed ciphertext.
/// The current private wire and its exact next-generation capability remain bounded.</summary>
internal sealed class V8FuseRandomWriteSession : IV8FuseRandomWriteHandle
{
    internal const int PageBytes = 1024 * 1024;
    internal const int MaxDirtyPages = 4;
    internal const long MaxLength = V8SequentialReplacementHttp.MaxPrivatePlainLength;

    private readonly V8PinnedReadScope _target;
    private readonly Func<long, Memory<byte>, CancellationToken, ValueTask<int>> _readBaseline;
    private readonly Action _releaseBaseline;
    private readonly Func<Stream, long, CancellationToken, Task<V8PinnedReadScope>>? _publish;
    internal delegate Task<V8PinnedReadScope> PublishDifferential(long length, IReadOnlyCollection<int> changed,
        Func<int, int, CancellationToken, ValueTask<byte[]>> readChanged, CancellationToken ct);
    private readonly PublishDifferential? _publishDifferential;
    private readonly Func<CancellationToken, Task>? _confirmUnchangedBaseline;
    // Even an uncertain stage attempt may have charged an immutable candidate.
    // Do not quietly skip an admission that could already have staged bodies.
    private bool _stageAttempted;
    private readonly long _maxLength, _originalLength;
    private readonly bool _scopedBootstrap;
    private readonly int _maxChangedChunks;
    private readonly Dictionary<long, byte[]> _dirty = new();
    private readonly V8PrivateOverlaySession? _overlay;
    private readonly V8InitialOverlaySession? _initialOverlay;
    private bool HasOverlay => _overlay is not null || _initialOverlay is not null;
    private sealed record StagedPage(V8PrivateOverlayPageHandle? Delta, V8InitialOverlayPageHandle? Initial, int ValidPrefix);
    private readonly Dictionary<long, StagedPage> _staged = new();
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _stop;
    private readonly CancellationToken _token;
    private readonly CancellationTokenRegistration _logout;
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private long _length, _baselineEnd;
    private bool _changed;
    private Task<V8PinnedReadScope>? _commit;
    // 0=mutable, 1=explicit fsync authorized, 2=closing uncommitted, 3=closing after fsync.
    private int _state, _baselineReleased;

    internal V8FuseRandomWriteSession(V8PinnedReadScope target, V8PinnedReadScope baselineScope, long baselineLength,
        Func<long, Memory<byte>, CancellationToken, ValueTask<int>> readBaseline, Action releaseBaseline,
        Func<Stream, long, CancellationToken, Task<V8PinnedReadScope>>? publish, CancellationToken login,
        PublishDifferential? publishDifferential = null, long? maxDifferentialLength = null, V8PrivateOverlaySession? overlay = null,
        int maxChangedChunks = CistaNasV8SigningIdentityClient.PrivateDifferentialMaxChangedChunks, long? maxScopedBootstrapLength = null,
        V8InitialOverlaySession? initialOverlay = null, Func<CancellationToken, Task>? confirmUnchangedBaseline = null)
    {
        _scopedBootstrap = maxScopedBootstrapLength is not null;
        _maxLength = initialOverlay?.MaxPlainLength ?? (publishDifferential is null ? maxScopedBootstrapLength ?? MaxLength
            : maxDifferentialLength ?? CistaNasV8SigningIdentityClient.PrivateDifferentialMaxLength);
        if (_maxLength is <= 0 or > CistaNasV8SigningIdentityClient.PrivateDifferentialMaxSupportedLength
            || maxChangedChunks is < 1 or > CistaNasV8SigningIdentityClient.PrivateDifferentialMaxSupportedChangedChunks
            || _scopedBootstrap && (publishDifferential is not null || target.ContentGeneration != 2
                || maxScopedBootstrapLength > V8SequentialReplacementHttp.MaxSupportedPlainLength)
            || publishDifferential is null && (maxDifferentialLength is not null || overlay is not null || maxChangedChunks != CistaNasV8SigningIdentityClient.PrivateDifferentialMaxChangedChunks))
            throw new ArgumentException("Invalid negotiated differential length.");
        if (initialOverlay is not null && (target.ContentGeneration != 1 || baselineLength != 0
                || initialOverlay.Target != target || publishDifferential is not null || _scopedBootstrap || overlay is not null)
            || target.File != baselineScope.File || target.ContentGeneration < (initialOverlay is null ? 2 : 1)
            || baselineScope.ContentGeneration != target.ContentGeneration - 1
            || baselineLength < 0 || baselineLength > _maxLength || !login.CanBeCanceled
            || (publish is null) == (publishDifferential is null))
            throw new ArgumentException("An exact bounded next-generation target and its authenticated baseline are required.");
        ArgumentNullException.ThrowIfNull(readBaseline);
        ArgumentNullException.ThrowIfNull(releaseBaseline);
        login.ThrowIfCancellationRequested();
        if (confirmUnchangedBaseline is not null && publishDifferential is null)
            throw new ArgumentException("Only a verified differential baseline can omit identical writes.");
        _publishDifferential = publishDifferential;
        _confirmUnchangedBaseline = confirmUnchangedBaseline;
        _maxChangedChunks = maxChangedChunks;
        _overlay = overlay;
        _initialOverlay = initialOverlay;
        // Empty create still needs one exact G1 publication on explicit fsync.
        _changed = initialOverlay is not null;
        _originalLength = baselineLength;
        (_target, _length, _baselineEnd, _readBaseline, _releaseBaseline, _publish) =
            (target, baselineLength, baselineLength, readBaseline, releaseBaseline, publish);
        _stop = CancellationTokenSource.CreateLinkedTokenSource(login);
        _token = _stop.Token;
        _logout = _token.Register(ClearIfIdle);
    }

    public V8PinnedReadScope Target => _target;
    public long Length => Interlocked.Read(ref _length);
    internal int RetainedDirtyBytes => _dirty.Count * PageBytes; // Inspect only while the handle is idle.

    public Task WriteAsync(ReadOnlyMemory<byte> source, long offset, CancellationToken ct = default)
        => WriteCoreAsync(source, offset, append: false, ct);

    // EOF is selected while holding the same gate as mutation and truncate,
    // not from a possibly stale kernel-provided offset.
    public Task AppendAsync(ReadOnlyMemory<byte> source, CancellationToken ct = default)
    {
        if (_publishDifferential is null && !_scopedBootstrap && _initialOverlay is null) throw new NotSupportedException("Append requires an explicit private mutable writer.");
        return WriteCoreAsync(source, 0, append: true, ct);
    }

    private Task WriteCoreAsync(ReadOnlyMemory<byte> source, long offset, bool append, CancellationToken ct)
        => RunAsync(async token =>
        {
            RequireMutable();
            if (append) offset = _length;
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            if (source.Length > PageBytes || offset > _maxLength || source.Length > _maxLength - offset)
                throw new V8FuseWriteLimitException();
            if (source.IsEmpty) return 0;

            long first = offset / PageBytes, last = (offset + source.Length - 1) / PageBytes;
            // Overlay eviction is not permission to accept a write that the
            // current bounded differential publication can never represent.
            if (_overlay is not null && ChangedOrdinals(Math.Max(_length, offset + source.Length),
                    _baselineEnd, first, last).Length > _maxChangedChunks)
                throw new V8FuseWriteLimitException();
            int missing = 0;
            for (long page = first; page <= last; page++) if (!_dirty.ContainsKey(page)) missing++;
            // Staging an eviction does not mutate the logical image or publish
            // a generation. A failed stage leaves that dirty page in RAM and
            // the current write request has not applied any new bytes.
            while (_dirty.Count + missing > MaxDirtyPages)
            {
                if (!HasOverlay) throw new V8FuseWriteLimitException();
                long evict = _dirty.Keys.Where(p => p < first || p > last).DefaultIfEmpty(-1).Min();
                if (evict < 0) throw new V8FuseWriteLimitException();
                var body = _dirty[evict];
                _staged.EnsureCapacity(_staged.Count + 1);
                _stageAttempted = true;
                var staged = _initialOverlay is { } initial
                    ? new StagedPage(null, await initial.StageAsync(checked((int)evict), body, token).ConfigureAwait(false), PageBytes)
                    : new StagedPage(await _overlay!.StageAsync(checked((int)evict), body, token).ConfigureAwait(false), null, PageBytes);
                _staged[evict] = staged;
                _dirty.Remove(evict);
                CryptographicOperations.ZeroMemory(body);
            }
            _dirty.EnsureCapacity(_dirty.Count + missing);
            var prepared = new Dictionary<long, byte[]>();
            try
            {
                for (long page = first; page <= last; page++)
                {
                    if (_dirty.ContainsKey(page)) continue;
                    var bytes = new byte[PageBytes];
                    prepared.Add(page, bytes);
                    long start = page * PageBytes;
                    if (offset <= start && offset + source.Length >= start + PageBytes) continue;
                    if (_staged.TryGetValue(page, out var candidate))
                        await CopyStagedAsync(candidate, 0, bytes, token).ConfigureAwait(false);
                    else await ReadBaselineExactlyAsync(start, bytes, token).ConfigureAwait(false);
                }
                token.ThrowIfCancellationRequested();
                foreach (var page in prepared)
                {
                    _dirty.Add(page.Key, page.Value);
                    _staged.Remove(page.Key); // prior immutable candidate stays charged server-side
                }
                prepared.Clear();
                int copied = 0;
                while (copied < source.Length)
                {
                    long at = offset + copied;
                    int within = (int)(at % PageBytes);
                    int take = Math.Min(source.Length - copied, PageBytes - within);
                    source.Span.Slice(copied, take).CopyTo(_dirty[at / PageBytes].AsSpan(within, take));
                    copied += take;
                }
                Interlocked.Exchange(ref _length, Math.Max(_length, offset + source.Length));
                _changed = true;
                return 0;
            }
            finally
            {
                foreach (var page in prepared.Values) CryptographicOperations.ZeroMemory(page);
            }
        }, ct);

    public Task SetLengthAsync(long length, CancellationToken ct = default)
        => RunAsync(token =>
        {
            RequireMutable();
            ArgumentOutOfRangeException.ThrowIfNegative(length);
            if (length > _maxLength) throw new V8FuseWriteLimitException();
            token.ThrowIfCancellationRequested();
            if (length == _length) return Task.FromResult(0);
            if (_overlay is not null && ChangedOrdinals(length, Math.Min(_baselineEnd, length)).Length
                    > _maxChangedChunks)
                throw new V8FuseWriteLimitException();
            if (length < _length)
            {
                // A discarded baseline suffix cannot reappear after a later extension.
                _baselineEnd = Math.Min(_baselineEnd, length);
                foreach (long page in _staged.Keys.ToArray())
                {
                    long start = page * PageBytes;
                    if (start >= length) _staged.Remove(page);
                    else if (start + PageBytes > length)
                    {
                        var candidate = _staged[page];
                        _staged[page] = candidate with { ValidPrefix = Math.Min(candidate.ValidPrefix, (int)(length - start)) };
                    }
                }
                foreach (long page in _dirty.Keys.ToArray())
                {
                    long start = page * PageBytes;
                    if (start >= length)
                    {
                        CryptographicOperations.ZeroMemory(_dirty[page]);
                        _dirty.Remove(page);
                    }
                    else if (start + PageBytes > length)
                        CryptographicOperations.ZeroMemory(_dirty[page].AsSpan((int)(length - start)));
                }
            }
            Interlocked.Exchange(ref _length, length);
            _changed = true;
            return Task.FromResult(0);
        }, ct);

    public Task<int> ReadAsync(Memory<byte> target, long offset, CancellationToken ct = default)
        => RunAsync(async token =>
        {
            RequireMutable(); // The private capability authorizes one publication only.
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            int n = (int)Math.Min(Math.Min(target.Length, PageBytes), Math.Max(0L, _length - offset));
            if (n == 0) return 0;
            // Do not expose a partially verified result if a later baseline range fails.
            byte[] scratch = new byte[n];
            try
            {
                await ReadLogicalAsync(offset, scratch, token).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
                scratch.AsMemory().CopyTo(target);
                return n;
            }
            finally { CryptographicOperations.ZeroMemory(scratch); }
        }, ct);

    public Task<V8PinnedReadScope> FsyncAsync(CancellationToken ct = default)
        => RunAsync(async token =>
        {
            // A clean fsync does not allocate an operation ID or send a save.
            if (!_changed && _commit is null) return new(_target.File, _target.ContentGeneration - 1);
            // Once an authorized publish starts, keep its one task/result. Do not
            // call a fresh encryptor with the same operation ID on ambiguous failure.
            if (_commit is null)
            {
                if (_confirmUnchangedBaseline is not null && !_stageAttempted
                    && _length == _originalLength && _baselineEnd == _originalLength && _dirty.Count != 0)
                    await RemoveVerifiedIdenticalPagesAsync(token).ConfigureAwait(false);
                int[]? changed = _publishDifferential is null ? null : ChangedOrdinals();
                if (changed is { Length: 0 } && _length == _originalLength)
                {
                    _changed = false;
                    return new(_target.File, _target.ContentGeneration - 1);
                }
                if (changed is not null && changed.Length > _maxChangedChunks)
                    throw new V8FuseWriteLimitException();
                if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
                    throw new ObjectDisposedException(nameof(V8FuseRandomWriteSession));
                _commit = PublishAsync(changed);
            }
            return await _commit.WaitAsync(token).ConfigureAwait(false);
        }, ct);

    // Compare only retained in-RAM dirty pages with the exact authenticated
    // predecessor. Geometry changes and any attempted remote staging are
    // deliberately excluded. No admission or publisher is invoked for an
    // identical image, but only after a fresh signed authority check.
    private async Task RemoveVerifiedIdenticalPagesAsync(CancellationToken ct)
    {
        byte[] baseline = new byte[PageBytes];
        List<long> identical = [];
        try
        {
            foreach (var page in _dirty)
            {
                long start = page.Key * PageBytes;
                int count = (int)Math.Clamp(_originalLength - start, 0, PageBytes);
                if (count == 0) continue;
                await ReadBaselineExactlyAsync(start, baseline.AsMemory(0, count), ct).ConfigureAwait(false);
                if (CryptographicOperations.FixedTimeEquals(baseline.AsSpan(0, count), page.Value.AsSpan(0, count)))
                    identical.Add(page.Key);
            }
            // A same-content write still requires the exact current predecessor:
            // do not silently accept it after another device has saved or moved
            // the file. Leave every dirty page in place if authority fails.
            if (identical.Count == _dirty.Count)
                await _confirmUnchangedBaseline!(ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            foreach (long page in identical)
            {
                CryptographicOperations.ZeroMemory(_dirty[page]);
                _dirty.Remove(page);
            }
        }
        finally { CryptographicOperations.ZeroMemory(baseline); }
    }

    // Geometry changes and discarded-then-reintroduced suffixes require
    // new authenticated ciphertext even when no dirty page exists for them.
    private int[] ChangedOrdinals() => ChangedOrdinals(_length, _baselineEnd);

    private int[] ChangedOrdinals(long length, long baselineEnd, long first = -1, long last = -1)
    {
        var result = new List<int>();
        int count = checked((int)Math.Max(1L, (length + PageBytes - 1) / PageBytes));
        for (int i = 0; i < count; i++)
        {
            long start = (long)i * PageBytes;
            long before = Math.Clamp(_originalLength - start, 0, PageBytes);
            long after = Math.Clamp(length - start, 0, PageBytes);
            if (_dirty.ContainsKey(i) || _staged.ContainsKey(i) || i >= first && i <= last || before != after || after > 0 && start + after > baselineEnd)
                result.Add(i);
        }
        return result.ToArray();
    }

    private async Task<V8PinnedReadScope> PublishAsync(int[]? changed)
    {
        try
        {
            V8PinnedReadScope result;
            if (changed is not null && _publishDifferential is not null)
                result = await _publishDifferential(_length, changed, ReadChangedAsync, _token).ConfigureAwait(false);
            else
            {
                using var stream = new FrozenStream(this, _length);
                result = await _publish!(stream, _length, _token).ConfigureAwait(false);
            }
            async ValueTask<byte[]> ReadChangedAsync(int ordinal, int length, CancellationToken ct)
            {
                long offset = (long)ordinal * PageBytes;
                if (changed is null || !changed.Contains(ordinal)
                    || length != Math.Clamp(_length - offset, 0, PageBytes))
                    throw new InvalidDataException("The frozen differential ordinal geometry changed.");
                byte[] bytes = new byte[length];
                try { await ReadLogicalAsync(offset, bytes, ct).ConfigureAwait(false); return bytes; }
                catch { CryptographicOperations.ZeroMemory(bytes); throw; }
            }
            if (result != _target) throw new InvalidDataException("The confirmed receipt was not the exact next generation.");
            return result;
        }
        finally
        {
            // No more reads or writes can start once fsync freezes this handle.
            // If its caller stopped waiting, the publisher still owns the pages
            // until this finally. Clear even when the handle remains open.
            Clear();
        }
    }

    private async Task ReadBaselineExactlyAsync(long start, Memory<byte> target, CancellationToken ct)
    {
        int count = (int)Math.Min(target.Length, Math.Max(0L, _baselineEnd - start));
        int offset = 0;
        while (offset < count)
        {
            ct.ThrowIfCancellationRequested();
            int n = await _readBaseline(start + offset, target.Slice(offset, count - offset), ct).ConfigureAwait(false);
            if (n <= 0 || n > count - offset) throw new EndOfStreamException("The pinned baseline changed length.");
            offset += n;
        }
        target.Span[count..].Clear();
    }

    // Called only under _gate or by the frozen stream while the publication owns the handle.
    private async Task ReadLogicalAsync(long offset, Memory<byte> target, CancellationToken ct)
    {
        int copied = 0;
        while (copied < target.Length)
        {
            ct.ThrowIfCancellationRequested();
            long at = offset + copied;
            int within = (int)(at % PageBytes);
            int take = Math.Min(target.Length - copied, PageBytes - within);
            var range = target.Slice(copied, take);
            if (_dirty.TryGetValue(at / PageBytes, out var page))
                page.AsMemory(within, take).CopyTo(range);
            else if (_staged.TryGetValue(at / PageBytes, out var candidate))
                await CopyStagedAsync(candidate, within, range, ct).ConfigureAwait(false);
            else await ReadBaselineExactlyAsync(at, range, ct).ConfigureAwait(false);
            copied += take;
        }
    }

    private async Task CopyStagedAsync(StagedPage candidate, int offset, Memory<byte> target, CancellationToken ct)
    {
        int count = Math.Max(0, Math.Min(target.Length, candidate.ValidPrefix - offset));
        if (count > 0)
        {
            var page = candidate.Initial is { } initial
                ? await (_initialOverlay ?? throw new InvalidOperationException("Missing initial overlay session.")).ReadAsync(initial, ct).ConfigureAwait(false)
                : await (_overlay ?? throw new InvalidOperationException("Missing overlay session."))
                    .ReadAsync(candidate.Delta ?? throw new InvalidOperationException("Missing delta candidate."), ct).ConfigureAwait(false);
            try { page.AsMemory(offset, count).CopyTo(target); }
            finally { CryptographicOperations.ZeroMemory(page); }
        }
        target.Span[count..].Clear();
    }

    private void RequireMutable()
    {
        if (Volatile.Read(ref _state) != 0) throw new IOException("This private V8 generation has been frozen; close and reopen.");
    }

    private async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> action, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _state) >= 2, this);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _token);
        await _gate.WaitAsync(linked.Token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _state) >= 2, this);
            linked.Token.ThrowIfCancellationRequested();
            return await action(linked.Token).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
            if (_token.IsCancellationRequested) ClearIfIdle();
        }
    }

    private void ClearIfIdle()
    {
        if (!_gate.Wait(0)) return;
        try
        {
            // Cancellation of a caller's wait must not wipe borrowed buffers
            // while the explicit publication is still running.
            if (_commit is { IsCompleted: false }) return;
            Clear();
        }
        finally { _gate.Release(); }
    }

    private void Clear()
    {
        foreach (var page in _dirty.Values) CryptographicOperations.ZeroMemory(page);
        _dirty.Clear();
        _staged.Clear();
        _overlay?.Dispose();
        _initialOverlay?.Dispose();
        if (Interlocked.Exchange(ref _baselineReleased, 1) == 0) _releaseBaseline();
    }

    public async ValueTask DisposeAsync()
    {
        int before;
        do
        {
            before = Volatile.Read(ref _state);
            if (before >= 2) { await _closed.Task.ConfigureAwait(false); return; }
        }
        while (Interlocked.CompareExchange(ref _state, before + 2, before) != before);
        try
        {
            // Release cancels uncommitted reads/writes, but waits for a save
            // that explicit fsync already authorized (login can still cancel it).
            if (before == 0) _stop.Cancel();
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_commit is not null)
                    try { await _commit.ConfigureAwait(false); } catch (Exception) { }
                Clear();
            }
            finally { _gate.Release(); }
        }
        finally { _logout.Dispose(); _stop.Dispose(); _closed.TrySetResult(); }
    }

    private sealed class FrozenStream(V8FuseRandomWriteSession session, long length) : Stream
    {
        private long _position;
        private bool _disposed;
        public override bool CanRead => !_disposed;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ct.ThrowIfCancellationRequested();
            int count = (int)Math.Min(Math.Min(buffer.Length, PageBytes), length - _position);
            if (count == 0) return 0;
            await session.ReadLogicalAsync(_position, buffer[..count], ct).ConfigureAwait(false);
            _position += count;
            return count;
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { _disposed = true; base.Dispose(disposing); }
    }
}
