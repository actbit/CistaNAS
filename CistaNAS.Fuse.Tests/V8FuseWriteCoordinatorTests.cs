using CistaNAS.FileSystem.Fuse;

namespace CistaNAS.Fuse.Tests;

public sealed class V8FuseWriteCoordinatorTests
{
    [Fact]
    public async Task NewFileUsesOneFrozenOperationAcrossLostCommitReplyAndThenAdvancesGeneration()
    {
        using var login = new CancellationTokenSource();
        var transport = new RecordingPublication(0);
        await using var handle = new V8FuseWriteCoordinator(16, ReadOnlyMemory<byte>.Empty,
            0, login.Token, transport.FreezeAsync);
        await handle.WriteAsync(new byte[] { 6, 7 }, 2);
        await handle.WriteAsync(new byte[] { 3 }, 0);
        Assert.Empty(transport.Preparations);
        await Assert.ThrowsAsync<IOException>(() => handle.FlushAsync());
        Assert.Equal(new byte[] { 3, 0, 6, 7 }, transport.Stored);
        await Assert.ThrowsAsync<IOException>(() => handle.WriteAsync(new byte[] { 9 }, 0));
        await Assert.ThrowsAsync<IOException>(() => handle.SetLengthAsync(3));

        Assert.Equal(1L, await handle.FlushAsync());
        Assert.Equal(1L, await handle.FlushAsync());
        var first = Assert.Single(transport.Preparations);
        Assert.Equal(0L, first.Expected);
        Assert.Equal(new[] { first.Id, first.Id }, transport.Attempts);

        await handle.WriteAsync(new byte[] { 9 }, 1);
        Assert.Equal(2L, await handle.FlushAsync());
        Assert.Equal(new byte[] { 3, 9, 6, 7 }, transport.Stored);
        Assert.Equal(1L, transport.Preparations[1].Expected);
        Assert.NotEqual(first.Id, transport.Preparations[1].Id);
    }

    [Fact]
    public async Task PinnedOverwritePreservesUnaffectedRangesAndNeverPublishesFromRelease()
    {
        using var login = new CancellationTokenSource();
        var transport = new RecordingPublication(7, loseFirst: false);
        await using var handle = new V8FuseWriteCoordinator(16, new byte[] { 1, 2, 3, 4 }, 7,
            login.Token, transport.FreezeAsync);
        await handle.WriteAsync(new byte[] { 8 }, 1);
        Assert.Equal(8L, await handle.FlushAsync());
        Assert.Equal(new byte[] { 1, 8, 3, 4 }, transport.Stored);
        Assert.Equal(7L, Assert.Single(transport.Preparations).Expected);

        await handle.SetLengthAsync(2);
        await handle.SetLengthAsync(4);
        var view = new byte[4];
        Assert.Equal(4, await handle.ReadAsync(view, 0));
        Assert.Equal(new byte[] { 1, 8, 0, 0 }, view);
        await handle.DisposeAsync();
        Assert.Single(transport.Attempts);
        Assert.Equal(new byte[] { 1, 8, 3, 4 }, transport.Stored);
    }

    [Fact]
    public async Task OverLimitAndRevokedWritesNeverHitPublication()
    {
        using var login = new CancellationTokenSource();
        var transport = new RecordingPublication(0);
        await using var handle = new V8FuseWriteCoordinator(8, ReadOnlyMemory<byte>.Empty, 0,
            login.Token, transport.FreezeAsync);
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => handle.WriteAsync(new byte[] { 1, 2 }, 7));
        await Assert.ThrowsAsync<V8FuseWriteLimitException>(() => handle.SetLengthAsync(long.MaxValue));
        await handle.WriteAsync(new byte[] { 1 }, 0);
        login.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handle.FlushAsync());
        Assert.Empty(transport.Preparations);
        Assert.Empty(transport.Attempts);
    }

    [Fact]
    public async Task TouchAndTruncateToZeroPublishExactGenerationsBeforeRelease()
    {
        using var login = new CancellationTokenSource();
        var transport = new RecordingPublication(0, loseFirst: false);
        await using var handle = new V8FuseWriteCoordinator(8, ReadOnlyMemory<byte>.Empty, 0,
            login.Token, transport.FreezeAsync);
        Assert.Empty(transport.Attempts);
        Assert.Equal(1L, await handle.FlushAsync());
        Assert.Empty(transport.Stored);
        Assert.Equal(1L, await handle.FlushAsync());
        await handle.WriteAsync(new byte[] { 6 }, 0);
        Assert.Equal(2L, await handle.FlushAsync());
        Assert.Equal(new byte[] { 6 }, transport.Stored);
        await handle.SetLengthAsync(0);
        Assert.Equal(3L, await handle.FlushAsync());
        Assert.Empty(transport.Stored);
        Assert.Equal(new long[] { 0, 1, 2 }, transport.Preparations.Select(x => x.Expected));
        await handle.DisposeAsync();
        Assert.Equal(3, transport.Attempts.Count);
    }

    [Fact]
    public async Task ExplicitIsolatedModeIsRequiredBeforeAnyBridgeAction()
    {
        await Assert.ThrowsAsync<NotSupportedException>(() => V8FuseOwnerWriteBinding.OpenIsolatedAsync(
            false, null!, null!, null!, null!, null, null!, CancellationToken.None));
    }

    private sealed class RecordingPublication(long current, bool loseFirst = true)
    {
        internal List<(Guid Id, long Expected)> Preparations { get; } = [];
        internal List<Guid> Attempts { get; } = [];
        internal byte[] Stored { get; private set; } = [];
        private Guid? _committed;

        internal Task<Func<CancellationToken, Task<long>>> FreezeAsync(ReadOnlyMemory<byte> input,
            long expected, Guid save, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Preparations.Add((save, expected));
            byte[] simulatedFrozen = input.ToArray();
            return Task.FromResult<Func<CancellationToken, Task<long>>>(stop =>
            {
                stop.ThrowIfCancellationRequested();
                Attempts.Add(save);
                if (_committed == save)
                {
                    Assert.Equal(Stored, simulatedFrozen);
                    return Task.FromResult(current);
                }
                Assert.Equal(current, expected);
                _committed = save;
                Stored = simulatedFrozen;
                current++;
                if (loseFirst && Attempts.Count == 1) throw new IOException("Synthetic success reply loss.");
                return Task.FromResult(current);
            });
        }
    }
}
