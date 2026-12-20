using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8FiniteStagedWriterTests
{
    [Fact]
    public async Task CallerCancellationRetainsCurrentBodyAndRejectsChangedOrdinal()
    {
        using var login = new CancellationTokenSource();
        using var request = new CancellationTokenSource();
        var (scope, dek) = Plan();
        byte[]? captured = null;
        int attempts = 0;
        var target = new Script((stage, bytes, ct) =>
        {
            if (++attempts == 1)
            {
                captured = bytes.ToArray();
                request.Cancel();
                ct.ThrowIfCancellationRequested();
            }
            Assert.Equal(captured, bytes.ToArray());
            return Task.FromResult(new V8FiniteStageReceipt(stage, V8FiniteWriteOutcome.AlreadyApplied));
        });
        using var writer = new V8FiniteStagedWriter(target, scope, [1], dek, [3], login.Token);
        byte[] supplied = [18, 52, 86];
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => writer.WriteChunkAsync(0, supplied, request.Token));
        supplied[0] = 0xA5;
        await Assert.ThrowsAsync<InvalidDataException>(() => writer.WriteChunkAsync(0, supplied));
        var staged = await writer.ResumeCurrentChunkAsync();
        Assert.Equal(Convert.ToHexString(SHA256.HashData(captured!)), staged.CiphertextSha256);
        await Assert.ThrowsAsync<InvalidDataException>(() => writer.WriteChunkAsync(0, supplied));
        Assert.Equal(staged, await writer.WriteChunkAsync(0, captured!));
        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task ConcurrentSupplyDoesNotQueueAnAdditionalCiphertextBuffer()
    {
        using var login = new CancellationTokenSource();
        var (scope, dek) = Plan();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int attempts = 0;
        var target = new Script(async (r, _, ct) =>
        {
            attempts++;
            if (r.Chunk.Ordinal == 0)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(ct);
            }
            return new(r, V8FiniteWriteOutcome.Applied);
        });
        using var writer = new V8FiniteStagedWriter(target, scope, [1], dek, [1, 1], login.Token);
        var first = writer.WriteChunkAsync(0, new byte[] { 1 });
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.ThrowsAsync<InvalidOperationException>(() => writer.WriteChunkAsync(1, new byte[] { 2 }));
            Assert.Equal(1, attempts);
        }
        finally { release.TrySetResult(); }
        await first;
        await writer.WriteChunkAsync(1, new byte[] { 2 });
        Assert.Equal(2, attempts);
    }

    [Theory]
    [InlineData(false, 3)]
    [InlineData(true, 1)]
    public async Task RetryBudgetExhaustionCannotBecomeConfirmedPublication(bool expire, int expectedAttempts)
    {
        using var login = new CancellationTokenSource();
        var clock = new TestClock();
        var (scope, dek) = Plan();
        int attempts = 0;
        var target = new Script((_, _, _) =>
        {
            attempts++;
            if (expire) clock.Advance(TimeSpan.FromSeconds(4));
            throw new V8FiniteAmbiguousResponseException("synthetic ambiguity");
        });
        using var writer = new V8FiniteStagedWriter(target, scope, [1], dek, [1], login.Token, clock);
        await Assert.ThrowsAsync<TimeoutException>(() => writer.WriteChunkAsync(0, new byte[] { 33 }));
        Assert.Equal(expectedAttempts, attempts);
        await Assert.ThrowsAsync<InvalidOperationException>(() => writer.CommitAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => writer.ResumeCurrentChunkAsync());
    }

    [Fact]
    public async Task WrongCommitReceiptDoesNotReportSuccess()
    {
        using var login = new CancellationTokenSource();
        var (scope, dek) = Plan();
        var target = new Script((r, _, _) => Task.FromResult(new V8FiniteStageReceipt(r, V8FiniteWriteOutcome.Applied)),
            (r, _) => Task.FromResult(new V8FiniteCommitReceipt(r.Scope with { SaveId = Guid.NewGuid() },
                r.IntentSha256, V8FiniteWriteOutcome.Applied, r.Scope.ExpectedGeneration + 1)));
        using var writer = new V8FiniteStagedWriter(target, scope, [1], dek, [1], login.Token);
        await Assert.ThrowsAsync<InvalidOperationException>(() => writer.CommitAsync());
        await writer.WriteChunkAsync(0, new byte[] { 33 });
        await Assert.ThrowsAsync<InvalidDataException>(() => writer.CommitAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => writer.CommitAsync());
    }

    private static (V8FiniteSaveScope, V8FileDekRecord) Plan()
    {
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        byte[] key = RandomNumberGenerator.GetBytes(32), group = RandomNumberGenerator.GetBytes(32);
        try { return (new(file, Guid.NewGuid(), 0), V8FileDekRecords.Wrap(key, group, file)); }
        finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(group); }
    }

    private sealed class Script(Func<V8FiniteStageRequest, ReadOnlyMemory<byte>, CancellationToken,
        Task<V8FiniteStageReceipt>> stage, Func<V8FiniteCommitRequest, CancellationToken, Task<V8FiniteCommitReceipt>>? commit = null)
        : IV8FiniteSaveTarget
    {
        public Task<V8FiniteStageReceipt> StageAsync(V8FiniteStageRequest r, ReadOnlyMemory<byte> b, CancellationToken ct) => stage(r, b, ct);
        public Task<V8FiniteCommitReceipt> CommitAsync(V8FiniteCommitRequest r, CancellationToken ct)
            => (commit ?? throw new InvalidOperationException("Unexpected commit in synthetic fixture."))(r, ct);
    }

    private sealed class TestClock : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        internal void Advance(TimeSpan span) => _ticks += span.Ticks;
    }
}
