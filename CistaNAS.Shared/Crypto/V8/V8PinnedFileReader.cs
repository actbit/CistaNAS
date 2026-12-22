using System.Diagnostics;
using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Independently expected authenticated V8 file identity and committed generation.</summary>
public sealed record V8PinnedReadScope(V8FileDekContext File, long ContentGeneration);

/// <summary>One ordinal of authenticated committed metadata, not a body download assertion.</summary>
public sealed record V8PinnedChunkMetadata(int Ordinal, int Revision, string CiphertextSha256);

/// <summary>In-process input, not a wire DTO. Only construct this with metadata independently
/// authenticated by a V8 data/control layer. A body download must not be its own source of
/// expected revision or digest. Uses existing strict ChaCha20-Poly1305 framing including
/// the 16-byte file salt prefix on chunk zero.</summary>
public sealed record V8AuthenticatedFileReadDescriptor(V8PinnedReadScope Scope, V8FileDekRecord FileDek,
    long PlaintextLength, int ChunkSize, string FileSaltHex, IReadOnlyList<V8PinnedChunkMetadata> Chunks);

public sealed record V8PinnedChunkRequest(V8PinnedReadScope Scope, int Ordinal, int Revision, int BodyLength);
public sealed record V8PinnedChunkReceipt(V8PinnedChunkRequest Request, int BytesWritten);

/// <summary>Fills the buffer with exactly the bounded requested ciphertext. Enforce response
/// scope, request generation, and exact stream length, rejecting extra bytes and truncation.
/// Honor cancellation, and never retain the destination after returning. No fallback.</summary>
public delegate ValueTask<V8PinnedChunkReceipt> V8PinnedChunkFetcher(V8PinnedChunkRequest request,
    Memory<byte> body, CancellationToken cancellationToken);

/// <summary>Native preview read-at core, not a route, mount, or writer. Each read publishes
/// at most 64 KiB, only after every touched chunk matches the pinned manifest and authenticates.
/// No disk is used; callers may opt in to one short-lived verified playback chunk in RAM.</summary>
public sealed class V8PinnedFileReader : IDisposable
{
    public const int MaxReadBytes = 64 * 1024;
    public const int MinChunkBytes = 4096;
    public const int MaxChunkBytes = 64 * 1024 * 1024;
    public const int MaxManifestChunks = 65_536;
    private const int BudgetUnitBytes = 1024 * 1024;
    private const int DigestBytes = 32;
    private const int MaxPlaybackCachedHandles = 16;
    private static readonly TimeSpan PlaybackFreshness = TimeSpan.FromSeconds(1);
    private static int _playbackCachedHandles;
    // Covers the body, its snapshot, decode input/output, and managed provider scratch.
    // This is not a process RSS limit or a limit on caller-owned buffers.
    private static readonly TransferMemoryBudget Budget = new(384);
    private readonly object _sync = new();
    private bool _emptyAuthenticated;
    private readonly SemaphoreSlim _singleRead = new(1, 1);
    private readonly CancellationTokenSource _stop;
    private readonly CancellationToken _stopped;
    private readonly CancellationToken _login;
    private readonly CancellationTokenRegistration _clearOnLogout;
    private readonly V8PinnedChunkFetcher _fetch;
    private readonly int _chunkSize;
    private readonly int[] _revisions;
    private readonly byte[] _ciphertextHashes;
    private readonly byte[] _salt;
    private byte[]? _dek;
    private byte[]? _staging;
    private bool _disposed;
    private Timer? _playbackCacheTimer;
    private byte[]? _playbackChunk;
    private int _playbackOrdinal = -1;
    private long _playbackCheckedAt;

    private V8PinnedFileReader(V8PinnedReadScope scope, long length, int chunkSize, int[] revisions,
        byte[] ciphertextHashes, byte[] salt, byte[] dek, V8PinnedChunkFetcher fetch, CancellationToken lifetime)
    {
        (Scope, Length, _chunkSize, _revisions, _ciphertextHashes, _salt, _dek, _fetch, _login) =
            (scope, length, chunkSize, revisions, ciphertextHashes, salt, dek, fetch, lifetime);
        _stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        _stopped = _stop.Token;
        _clearOnLogout = lifetime.UnsafeRegister(static state => ((V8PinnedFileReader)state!).ClearSecrets(), this);
    }

    public V8PinnedReadScope Scope { get; }
    public long Length { get; }

    /// <summary>Ends on the authenticated login lifetime or disposal of this read handle.</summary>
    public CancellationToken Cancellation => _stopped;

    /// <summary>Opt in to one verified chunk (up to 1 MiB) for short positioned playback
    /// reads. This handle never rebinds to another file or generation. Same-chunk local
    /// reuse can delay noticing a server-side change for at most one second; hits do not
    /// extend this interval. Local logout/disposal cancels and clears immediately.
    /// Native decoder buffering is independent of this reader's lifetime.</summary>
    public void EnableShortLivedPlaybackChunkCache()
    {
        lock (_sync)
        {
            CheckActive(CancellationToken.None);
            if (_chunkSize > BudgetUnitBytes || _playbackCacheTimer is not null) return;
            _playbackCacheTimer = new Timer(static state => ((V8PinnedFileReader)state!).ExpirePlaybackChunk(),
                this, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
    }

    /// <summary>Open only with the authenticated authority's separately expected scope.
    /// Layout and chunk references are snapshotted. The caller owns and clears groupKey;
    /// only the unwrapped file DEK is retained here.</summary>
    public static V8PinnedFileReader Open(V8PinnedReadScope expectedScope, V8AuthenticatedFileReadDescriptor descriptor,
        byte[] groupKey, V8PinnedChunkFetcher fetch, CancellationToken loginLifetime)
    {
        ArgumentNullException.ThrowIfNull(expectedScope);
        ArgumentNullException.ThrowIfNull(descriptor);
        ArgumentNullException.ThrowIfNull(fetch);
        if (!loginLifetime.CanBeCanceled)
            throw new ArgumentException("A V8 read handle requires a cancellable login.", nameof(loginLifetime));
        loginLifetime.ThrowIfCancellationRequested();
        if (expectedScope.ContentGeneration <= 0 || descriptor.Scope != expectedScope
            || !V8FileDekRecords.MatchesForStorage(descriptor.FileDek, expectedScope.File)
            || descriptor.PlaintextLength is < 0 or > E2eeCrypto.MaxPlainSize
            || descriptor.ChunkSize is < MinChunkBytes or > MaxChunkBytes)
            throw new InvalidDataException("Invalid or mismatched authenticated V8 read layout.");

        long count = Math.Max(1L, (descriptor.PlaintextLength + descriptor.ChunkSize - 1L) / descriptor.ChunkSize);
        if (count > MaxManifestChunks || descriptor.Chunks is null || descriptor.Chunks.Count != count)
            throw new InvalidDataException("The V8 chunk manifest is invalid or exceeds the inline read limit.");
        var salt = ParseHex(descriptor.FileSaltHex, E2eeCrypto.SaltSize);
        var revisions = new int[(int)count];
        var hashes = new byte[(int)count * DigestBytes];
        for (int ordinal = 0; ordinal < count; ordinal++)
        {
            loginLifetime.ThrowIfCancellationRequested();
            var entry = descriptor.Chunks[ordinal];
            if (entry is null || entry.Ordinal != ordinal || entry.Revision < 0)
                throw new InvalidDataException("Invalid V8 chunk manifest ordinal or revision.");
            revisions[ordinal] = entry.Revision;
            ParseHex(entry.CiphertextSha256, DigestBytes).CopyTo(hashes, ordinal * DigestBytes);
        }

        byte[] dek = V8FileDekRecords.Unwrap(descriptor.FileDek, groupKey, expectedScope.File);
        try
        {
            loginLifetime.ThrowIfCancellationRequested();
            return new(expectedScope, descriptor.PlaintextLength, descriptor.ChunkSize, revisions, hashes, salt,
                dek, fetch, loginLifetime);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(dek);
            throw;
        }
    }

    /// <summary>Reads at an explicit offset. Failure or cancellation leaves destination unchanged.
    /// A shorter successful result can reflect the read cap or EOF. For an empty file,
    /// the first read still authenticates its committed zero-byte ciphertext chunk.</summary>
    public async ValueTask<int> ReadAsync(long offset, Memory<byte> destination, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        lock (_sync) ObjectDisposedException.ThrowIf(_disposed, this);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(_stopped, ct);
        var token = operation.Token;
        await _singleRead.WaitAsync(token).ConfigureAwait(false);
        byte[]? scratch = null;
        try
        {
            bool verifyEmpty;
            lock (_sync)
            {
                CheckActive(token);
                int size = (int)Math.Min(Math.Min(destination.Length, MaxReadBytes), Math.Max(0L, Length - offset));
                verifyEmpty = Length == 0 && !_emptyAuthenticated;
                if (!verifyEmpty && size == 0) return 0;
                if (!verifyEmpty) _staging = scratch = new byte[size];
            }

            if (verifyEmpty)
            {
                await CopyVerifiedChunkAsync(0, 0, 0, Memory<byte>.Empty, token).ConfigureAwait(false);
                lock (_sync)
                {
                    CheckActive(token);
                    _emptyAuthenticated = true;
                    return 0;
                }
            }

            for (int copied = 0; copied < scratch!.Length;)
            {
                token.ThrowIfCancellationRequested();
                long position = offset + copied;
                int ordinal = (int)(position / _chunkSize);
                int within = (int)(position % _chunkSize);
                int plainLength = (int)Math.Min(_chunkSize, Length - (long)ordinal * _chunkSize);
                int take = Math.Min(scratch.Length - copied, plainLength - within);
                await CopyVerifiedChunkAsync(ordinal, plainLength, within, scratch.AsMemory(copied, take), token)
                    .ConfigureAwait(false);
                copied += take;
            }

            lock (_sync)
            {
                CheckActive(token);
                scratch.AsMemory().CopyTo(destination);
                return scratch.Length;
            }
        }
        finally
        {
            lock (_sync)
            {
                if (scratch is not null) CryptographicOperations.ZeroMemory(scratch);
                _staging = null;
            }
            _singleRead.Release();
        }
    }

    private async Task CopyVerifiedChunkAsync(int ordinal, int plaintextLength, int offset, Memory<byte> target,
        CancellationToken ct)
    {
        lock (_sync)
        {
            CheckActive(ct);
            if (_playbackChunk is { } cached)
            {
                if (_playbackOrdinal == ordinal && cached.Length == plaintextLength
                    && Stopwatch.GetElapsedTime(_playbackCheckedAt) < PlaybackFreshness)
                {
                    cached.AsMemory(offset, target.Length).CopyTo(target);
                    return;
                }
                // Seek to a different ordinal or a stale local entry: make the normal
                // current-generation, current-authority request and verify all bytes again.
                DropPlaybackChunkLocked();
            }
        }

        int bodyLength = plaintextLength + E2eeCrypto.ChunkOverhead + (ordinal == 0 ? E2eeCrypto.SaltSize : 0);
        int cost = (bodyLength * 5 + MaxReadBytes + BudgetUnitBytes - 1) / BudgetUnitBytes;
        using var reservation = await Budget.ReserveAsync(cost, ct).ConfigureAwait(false);
        var request = new V8PinnedChunkRequest(Scope, ordinal, _revisions[ordinal], bodyLength);
        byte[] downloaded = new byte[bodyLength];
        byte[]? encoded = null, dek = null, plain = null;
        try
        {
            var received = await _fetch(request, downloaded, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (received is null || received.Request != request || received.BytesWritten != bodyLength)
                throw new InvalidDataException("Incorrect V8 source scope, generation, ordinal, revision or body length.");
            encoded = downloaded.ToArray(); // Decode the same owned snapshot that was checked.
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(encoded),
                    _ciphertextHashes.AsSpan(ordinal * DigestBytes, DigestBytes))
                || (ordinal == 0 && !encoded.AsSpan(0, E2eeCrypto.SaltSize).SequenceEqual(_salt)))
                throw new InvalidDataException("The V8 ciphertext differs from the pinned manifest.");

            lock (_sync)
            {
                CheckActive(ct);
                dek = _dek!.ToArray(); // Never keep a DEK copy through a network await.
            }
            plain = E2eeCrypto.DecryptStrictPinnedChunk(encoded, dek, ordinal, request.Revision);
            if (plain.Length != plaintextLength)
                throw new InvalidDataException("Invalid V8 plaintext length.");
            lock (_sync)
            {
                CheckActive(ct);
                plain.AsMemory(offset, target.Length).CopyTo(target);
                if (TryRetainPlaybackChunkLocked(ordinal, plain)) plain = null;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(downloaded);
            if (encoded is not null) CryptographicOperations.ZeroMemory(encoded);
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }
    }

    private bool TryRetainPlaybackChunkLocked(int ordinal, byte[] plaintext)
    {
        if (_playbackCacheTimer is null || plaintext.Length is 0 or > BudgetUnitBytes) return false;
        if (Interlocked.Increment(ref _playbackCachedHandles) > MaxPlaybackCachedHandles)
        {
            Interlocked.Decrement(ref _playbackCachedHandles);
            return false;
        }
        _playbackChunk = plaintext;
        _playbackOrdinal = ordinal;
        _playbackCheckedAt = Stopwatch.GetTimestamp();
        _playbackCacheTimer.Change(PlaybackFreshness, Timeout.InfiniteTimeSpan);
        return true;
    }

    private void ExpirePlaybackChunk()
    {
        lock (_sync)
        {
            if (_playbackChunk is null) return;
            var remaining = PlaybackFreshness - Stopwatch.GetElapsedTime(_playbackCheckedAt);
            if (remaining <= TimeSpan.Zero) DropPlaybackChunkLocked();
            else _playbackCacheTimer?.Change(remaining, Timeout.InfiniteTimeSpan);
        }
    }

    private void DropPlaybackChunkLocked()
    {
        if (_playbackChunk is not { } bytes) return;
        CryptographicOperations.ZeroMemory(bytes);
        _playbackChunk = null;
        _playbackOrdinal = -1;
        Interlocked.Decrement(ref _playbackCachedHandles);
    }

    private void CheckActive(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        _login.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    private static byte[] ParseHex(string? hex, int bytes)
    {
        if (hex is null || hex.Length != bytes * 2 || !hex.All(Uri.IsHexDigit))
            throw new InvalidDataException("Invalid V8 manifest salt or digest encoding.");
        return Convert.FromHexString(hex);
    }

    private void ClearSecrets()
    {
        lock (_sync)
        {
            DropPlaybackChunkLocked();
            _playbackCacheTimer?.Dispose();
            _playbackCacheTimer = null;
            if (_dek is not null) CryptographicOperations.ZeroMemory(_dek);
            _dek = null;
            if (_staging is not null) CryptographicOperations.ZeroMemory(_staging);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            ClearSecrets();
        }
        try { _stop.Cancel(); }
        finally
        {
            _clearOnLogout.Dispose();
            _stop.Dispose();
        }
    }
}
