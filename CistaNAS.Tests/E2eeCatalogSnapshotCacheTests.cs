using Microsoft.Extensions.Logging.Abstractions;
using CistaNAS.Web.Services;

namespace CistaNAS.Tests;

public sealed class E2eeCatalogSnapshotCacheTests
{
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(1);
    private static E2eeCatalogSnapshot Make(long revision, byte contents = 4)
        => E2eeCatalogSnapshot.Create(revision, [contents]);

    private static MemoryE2eeCatalogSnapshotCache Cache(TimeProvider clock, int capacity = 3)
        => new(capacity, 8_192, Ttl, clock);

    [Fact]
    public async Task MemoryExpiryDoesNotSlideAndCapacityEvictsLeastRecent()
    {
        var clock = new FakeClock();
        var cache = Cache(clock, 2);
        await cache.StoreAsync("a", Make(1), false, default);
        await cache.StoreAsync("b", Make(2), false, default);
        clock.Advance(900);
        Assert.NotNull(await cache.GetAsync("a", default));
        await cache.StoreAsync("c", Make(3), false, default);
        Assert.Null(await cache.GetAsync("b", default));
        Assert.NotNull(await cache.GetAsync("a", default));
        clock.Advance(110);
        Assert.Null(await cache.GetAsync("a", default));
        Assert.NotNull(await cache.GetAsync("c", default));
    }

    [Fact]
    public async Task MemoryRejectsOlderFillAndEqualVersionHashCollision()
    {
        var cache = Cache(new FakeClock());
        await cache.StoreAsync("a", Make(12, 1), true, default);
        await cache.StoreAsync("a", Make(11, 2), false, default);
        Assert.Equal(12, (await cache.GetAsync("a", default))!.Revision);
        await cache.StoreAsync("a", Make(12, 9), false, default);
        Assert.Null(await cache.GetAsync("a", default));
    }

    [Fact]
    public async Task LateSingleFlightReadCannotUndoCommittedCacheAcrossThreads()
    {
        var clock = new FakeClock();
        var cache = Cache(clock);
        var snapshots = new E2eeCatalogSnapshots(cache, Ttl, 3, clock, NullLogger<E2eeCatalogSnapshots>.Instance);
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int reads = 0;
        Task<E2eeCatalogSnapshot> Start() => snapshots.ReadAsync("a", async ct =>
        {
            Interlocked.Increment(ref reads);
            waiting.TrySetResult();
            await release.Task.WaitAsync(ct);
            return Make(1);
        }, _ => true, default);

        // The in-memory cache lookup is synchronous. Start returns after each
        // reader joins the pending flight, so the commit cannot overtake setup.
        var inflight = Enumerable.Range(0, 20).Select(_ => Start()).ToArray();
        try
        {
            await waiting.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await snapshots.CommittedAsync("a", Make(2));
            var current = await snapshots.ReadAsync("a", _ => throw new InvalidOperationException("cache miss"), _ => true, default);
            Assert.Equal(2, current.Revision);
        }
        finally { release.TrySetResult(); }

        await Task.WhenAll(inflight).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, reads);
        Assert.Equal(2, (await cache.GetAsync("a", default))!.Revision);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task InvalidCachedHashOrRevisionFallsBackToCanonical(bool corruptHash)
    {
        var clock = new FakeClock();
        var cache = Cache(clock);
        var snapshots = new E2eeCatalogSnapshots(cache, Ttl, 3, clock, NullLogger<E2eeCatalogSnapshots>.Instance);
        var bad = corruptHash ? Make(3) with { Sha256 = new string('0',64) } : Make(8);
        await cache.StoreAsync("a", bad, false, default);
        var found = await snapshots.ReadAsync("a", _ => Task.FromResult(Make(4)), item => item.Revision == 3, default);
        Assert.Equal(4, found.Revision);
        Assert.True(found.HasValidHash());
    }

    [Fact]
    public async Task OversizedCommitReplacesOldBytesWithARevisionTombstone()
    {
        var clock = new FakeClock();
        var cache = Cache(clock);
        var snapshots = new E2eeCatalogSnapshots(cache, Ttl, 3, clock, NullLogger<E2eeCatalogSnapshots>.Instance, 32);
        await cache.StoreAsync("a", Make(1), false, default);
        using var large = new MemoryStream();
        large.Write(new byte[128]);
        await snapshots.CommittedAsync("a", 2, large.ToArray());
        Assert.Null(await cache.GetAsync("a", default));
        await cache.StoreAsync("a", Make(1), false, default);
        Assert.Null(await cache.GetAsync("a", default));
    }

    [Fact]
    public async Task CacheMissObservedBeforeCommitIsRecheckedBeforeLoadingStorage()
    {
        var clock = new FakeClock();
        var inner = Cache(clock);
        var delayed = new DelayFirstMiss(inner);
        var snapshots = new E2eeCatalogSnapshots(delayed, Ttl, 3, clock,
            NullLogger<E2eeCatalogSnapshots>.Instance);
        int storageReads = 0;
        var pending = snapshots.ReadAsync("a", _ =>
        {
            Interlocked.Increment(ref storageReads);
            return Task.FromResult(Make(1));
        }, _ => true, default);
        try
        {
            await delayed.Observed.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await snapshots.CommittedAsync("a", Make(2));
        }
        finally { delayed.Release.TrySetResult(); }
        Assert.Equal(2, (await pending.WaitAsync(TimeSpan.FromSeconds(10))).Revision);
        Assert.Equal(0, Volatile.Read(ref storageReads));
    }

    private sealed class DelayFirstMiss(IE2eeCatalogSnapshotCache inner) : IE2eeCatalogSnapshotCache
    {
        private int _once;
        public TaskCompletionSource Observed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<E2eeCatalogSnapshot?> GetAsync(string key, CancellationToken ct)
        {
            var value = await inner.GetAsync(key, ct);
            if (value is null && Interlocked.Exchange(ref _once, 1) == 0)
            {
                Observed.TrySetResult();
                // Return a lookup result already captured, even if its budget
                // expires before the delayed response is delivered.
                await Release.Task;
            }
            return value;
        }

        public ValueTask StoreAsync(string key, E2eeCatalogSnapshot snapshot, bool committed, CancellationToken ct)
            => inner.StoreAsync(key, snapshot, committed, ct);
        public ValueTask RemoveAsync(string key, CancellationToken ct) => inner.RemoveAsync(key, ct);
    }

    private sealed class FakeClock : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public void Advance(int ms) => _ticks += TimeSpan.FromMilliseconds(ms).Ticks;
    }
}
