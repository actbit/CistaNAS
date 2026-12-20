using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

// In-process proof, not a wire contract or authorization grant. The destination must
// independently admit the operation and derive immutable object addresses server-side.
internal sealed record V8FiniteSaveScope(V8FileDekContext File, Guid SaveId, long ExpectedGeneration);
internal sealed record V8FiniteChunkStamp(int Ordinal, int Length, string CiphertextSha256);
internal sealed record V8FiniteStageRequest(V8FiniteSaveScope Scope, V8FiniteChunkStamp Chunk);
internal sealed record V8FiniteStageReceipt(V8FiniteStageRequest Request, V8FiniteWriteOutcome Outcome);
internal sealed record V8FiniteCommitRequest(V8FiniteSaveScope Scope, byte[] EncryptedMetadata, V8FileDekRecord Dek,
    V8FiniteChunkStamp[] Chunks, string IntentSha256);
internal sealed record V8FiniteCommitReceipt(V8FiniteSaveScope Scope, string IntentSha256,
    V8FiniteWriteOutcome Outcome, long? OriginalGeneration);
internal enum V8FiniteWriteOutcome { Applied, AlreadyApplied, Rejected }

// Never translate auth failure, a changed payload, or out-of-scope receipt into this exception.
internal sealed class V8FiniteAmbiguousResponseException(string message) : IOException(message);

internal interface IV8FiniteSaveTarget
{
    // Destination must compare exact immutable stored bytes before acknowledging.
    // Do not mutate or retain the encrypted body after return.
    Task<V8FiniteStageReceipt> StageAsync(V8FiniteStageRequest request, ReadOnlyMemory<byte> body, CancellationToken ct);
    // Atomic catalog CAS with durable exact-intent receipt is a destination responsibility.
    Task<V8FiniteCommitReceipt> CommitAsync(V8FiniteCommitRequest request, CancellationToken ct);
}

/// <summary>Dormant known-length client proof. Accept one ciphertext chunk at a time without
/// prehashing the file; hold only one pending payload. No HTTP, cleanup, keys, or durable resume.</summary>
internal sealed class V8FiniteStagedWriter : IDisposable
{
    internal const int MaxChunks = 4;
    internal const int MaxChunkBytes = 1024 * 1024;
    internal const int MaxAttempts = 3;
    private readonly V8FiniteSaveScope _scope;
    private readonly IV8FiniteSaveTarget _target;
    private readonly byte[] _metadata;
    private readonly V8FileDekRecord _dek;
    private readonly int[] _lengths;
    private readonly V8FiniteChunkStamp[] _confirmed;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _window;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _stop;
    private readonly CancellationToken _lifetime;
    private readonly CancellationTokenRegistration _clearOnEnd;
    private Pending? _pending;
    private RetryBudget? _publishBudget;
    private V8FiniteCommitReceipt? _completion;
    private int _next, _disposed;
    private bool _failed;

    internal V8FiniteStagedWriter(IV8FiniteSaveTarget target, V8FiniteSaveScope scope, byte[] encryptedMetadata,
        V8FileDekRecord dek, IReadOnlyList<int> expectedCiphertextLengths, CancellationToken loginLifetime,
        TimeProvider? clock = null, TimeSpan? retryWindow = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(scope);
        int count = expectedCiphertextLengths?.Count ?? 0;
        if (scope.SaveId == Guid.Empty || scope.ExpectedGeneration is < 0 or long.MaxValue
            || !V8FileDekRecords.MatchesForStorage(dek, scope.File) || encryptedMetadata is not { Length: >= 1 and <= 65_536 }
            || count is < 1 or > MaxChunks)
            throw new ArgumentException("Invalid finite V8 save plan.", nameof(scope));
        if (!loginLifetime.CanBeCanceled) throw new ArgumentException("V8 save requires a revocable login.", nameof(loginLifetime));
        loginLifetime.ThrowIfCancellationRequested();
        _lengths = new int[count];
        for (int i = 0; i < _lengths.Length; i++)
            if ((_lengths[i] = expectedCiphertextLengths![i]) is < 1 or > MaxChunkBytes)
                throw new ArgumentException("Out-of-bounds V8 ordinal length.", nameof(expectedCiphertextLengths));
        _window = retryWindow ?? TimeSpan.FromSeconds(3);
        if (_window <= TimeSpan.Zero || _window > TimeSpan.FromSeconds(10))
            throw new ArgumentOutOfRangeException(nameof(retryWindow));
        (_target, _scope, _metadata, _dek, _clock) =
            (target, scope, encryptedMetadata.ToArray(), dek with { EncodedEnvelope = dek.EncodedEnvelope.ToArray() },
                clock ?? TimeProvider.System);
        _confirmed = new V8FiniteChunkStamp[_lengths.Length];
        _stop = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime);
        _lifetime = _stop.Token;
        _clearOnEnd = _lifetime.UnsafeRegister(static x => ((V8FiniteStagedWriter)x!).ClearIfIdle(), this);
    }

    internal Task<V8FiniteChunkStamp> WriteChunkAsync(int ordinal, ReadOnlyMemory<byte> ciphertext, CancellationToken ct = default)
        => SerializedAsync(async token =>
        {
            if (ordinal < 0 || ordinal >= _lengths.Length || ordinal > _next || ciphertext.Length != _lengths[ordinal])
                throw new InvalidDataException("The V8 ordinal is out of order or has the wrong declared length.");
            var stamp = new V8FiniteChunkStamp(ordinal, ciphertext.Length, Digest(ciphertext.Span));
            if (ordinal < _next)
            {
                if (_confirmed[ordinal] != stamp)
                    throw new InvalidDataException("A confirmed V8 ordinal cannot change bytes.");
                return stamp;
            }
            if (_pending is { } pending && pending.Request.Chunk != stamp)
                throw new InvalidDataException("A pending V8 ordinal cannot change bytes.");
            if (_pending is null)
            {
                byte[] owned = ciphertext.ToArray();
                if (Digest(owned) != stamp.CiphertextSha256)
                {
                    CryptographicOperations.ZeroMemory(owned);
                    throw new InvalidDataException("V8 source changed while copying the supplied chunk.");
                }
                _pending = new(new(_scope, stamp), owned, new(_clock, _window));
            }
            return await StagePendingAsync(token).ConfigureAwait(false);
        }, ct);

    internal Task<V8FiniteChunkStamp> ResumeCurrentChunkAsync(CancellationToken ct = default) => SerializedAsync(StagePendingAsync, ct);

    private async Task<V8FiniteChunkStamp> StagePendingAsync(CancellationToken ct)
    {
        var item = _pending ?? throw new InvalidOperationException("No pending V8 ordinal.");
        try
        {
            var result = await RetryAsync(item.Budget, token =>
            {
                if (Digest(item.Body) != item.Request.Chunk.CiphertextSha256)
                    throw new InvalidDataException("Retained encrypted bytes changed before a V8 retry.");
                return _target.StageAsync(item.Request, item.Body, token);
            }, ct).ConfigureAwait(false);
            if (result is null || result.Request != item.Request || !Confirmed(result.Outcome))
                throw new InvalidDataException("No receipt for the exact staged V8 ordinal.");
            _confirmed[_next++] = item.Request.Chunk;
            ClearPending();
            return item.Request.Chunk;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { _failed = true; ClearPending(); throw; }
    }

    internal Task<V8FiniteCommitReceipt> CommitAsync(CancellationToken ct = default) => SerializedAsync(async token =>
    {
        if (_completion is not null) return _completion;
        if (_next != _lengths.Length || _pending is not null)
            throw new InvalidOperationException("Incomplete V8 saves cannot be published.");
        _publishBudget ??= new(_clock, _window);
        string digest = ComputeIntentDigest(_scope, _metadata, _dek, _confirmed);
        try
        {
            var result = await RetryAsync(_publishBudget, attempt => _target.CommitAsync(new(_scope,
                _metadata.ToArray(), _dek with { EncodedEnvelope = _dek.EncodedEnvelope.ToArray() },
                _confirmed.ToArray(), digest), attempt), token).ConfigureAwait(false);
            if (result is null || result.Scope != _scope || result.IntentSha256 != digest
                || result.OriginalGeneration != _scope.ExpectedGeneration + 1 || !Confirmed(result.Outcome))
                throw new InvalidDataException("No receipt for the exact V8 publication.");
            return _completion = result;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch { _failed = true; throw; }
    }, ct);

    // Local correlation only; does not replace the authoritative server's authenticated intent.
    internal static string ComputeIntentDigest(V8FiniteSaveScope scope, byte[] metadata, V8FileDekRecord dek,
        V8FiniteChunkStamp[] chunks) => Digest(JsonSerializer.SerializeToUtf8Bytes(
            new ProofIntent("cista-v8-finite-save-proof/1", scope, metadata, dek, chunks)));

    private static bool Confirmed(V8FiniteWriteOutcome value) => value is V8FiniteWriteOutcome.Applied or V8FiniteWriteOutcome.AlreadyApplied;
    private static string Digest(ReadOnlySpan<byte> data) => Convert.ToHexString(SHA256.HashData(data));

    private async Task<T> SerializedAsync<T>(Func<CancellationToken, Task<T>> action, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(_lifetime, ct);
        var token = linked.Token;
        token.ThrowIfCancellationRequested();
        // No arbitrary queue of producer-owned input buffers.
        if (!_gate.Wait(0)) throw new InvalidOperationException("Another finite V8 save operation is in progress.");
        try
        {
            token.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (_failed) throw new InvalidOperationException("This V8 save must be reconciled by its stable save ID.");
            return await action(token).ConfigureAwait(false);
        }
        finally
        {
            if (_lifetime.IsCancellationRequested || Volatile.Read(ref _disposed) != 0) ClearPending();
            _gate.Release();
            if (_lifetime.IsCancellationRequested || Volatile.Read(ref _disposed) != 0) ClearIfIdle();
        }
    }

    private async Task<T> RetryAsync<T>(RetryBudget budget, Func<CancellationToken, Task<T>> send, CancellationToken ct)
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            using var timeout = new CancellationTokenSource(budget.Begin(), _clock);
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, ct);
            try
            {
                T result = await send(attempt.Token).ConfigureAwait(false);
                attempt.Token.ThrowIfCancellationRequested();
                if (budget.Remaining <= TimeSpan.Zero) throw new TimeoutException("Late V8 operation response.");
                return result;
            }
            catch (V8FiniteAmbiguousResponseException ex)
            {
                ct.ThrowIfCancellationRequested();
                if (timeout.IsCancellationRequested || budget.Remaining <= TimeSpan.Zero || budget.Attempts == MaxAttempts)
                    throw new TimeoutException("The V8 save cannot be confirmed within its retry budget.", ex);
            }
            catch (OperationCanceledException ex) when (timeout.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                throw new TimeoutException("V8 save retry window expired.", ex);
            }
        }
    }

    private void ClearPending()
    {
        if (_pending is not null) CryptographicOperations.ZeroMemory(_pending.Body);
        _pending = null;
    }

    private void ClearIfIdle()
    {
        if (!_gate.Wait(0)) return; // Never zero memory while a provider is using it.
        try { ClearPending(); }
        finally { _gate.Release(); }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _stop.Cancel(); }
        finally { ClearIfIdle(); _clearOnEnd.Dispose(); _stop.Dispose(); }
    }

    private sealed record Pending(V8FiniteStageRequest Request, byte[] Body, RetryBudget Budget);
    private sealed record ProofIntent(string Format, V8FiniteSaveScope Scope, byte[] Metadata, V8FileDekRecord Dek,
        V8FiniteChunkStamp[] Chunks);

    private sealed class RetryBudget(TimeProvider clock, TimeSpan window)
    {
        private readonly long _start = clock.GetTimestamp();
        internal int Attempts { get; private set; }
        internal TimeSpan Remaining => window - clock.GetElapsedTime(_start);

        internal TimeSpan Begin()
        {
            var remaining = Remaining;
            if (Attempts >= MaxAttempts || remaining <= TimeSpan.Zero) throw new TimeoutException("V8 retry budget exhausted.");
            Attempts++;
            return remaining;
        }
    }
}
