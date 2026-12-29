using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Api;
using Xunit;

namespace CistaNAS.Tests;

public sealed class V8OwnerReadLeaseCacheTests
{
    private sealed class TestClock : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => ticks;
        public void Advance(TimeSpan elapsed) => ticks += elapsed.Ticks;
    }

    private static V8PinnedReadScope NewScope() => new(new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1), 1);
    private static V8PinnedFileReadEndpoints.LeaseChunk Chunk(int ordinal = 0)
        => new("immutable/" + ordinal, ordinal, 64, new string('A', 64), 0);

    [Fact]
    public void ExactLoginAccountAndScopeAreRequiredAndDuplicateOpenReusesSnapshot()
    {
        var clock = new TestClock();
        var cache = new V8PinnedFileReadEndpoints.ReadLeaseCache(clock);
        Guid login = Guid.NewGuid();
        var scope = NewScope();
        var token = Assert.IsType<Guid>(cache.Open("owner", login, scope, () => [Chunk()]));
        Assert.Equal(token, cache.Open("owner", login, scope, () => throw new InvalidOperationException("Already captured")));
        Assert.Equal(Chunk(), cache.Find(token, "owner", login, scope, 0));
        Assert.Null(cache.Find(token, "other", login, scope, 0));
        Assert.Null(cache.Find(token, "owner", Guid.NewGuid(), scope, 0));
        Assert.Null(cache.Find(token, "owner", login, scope with { ContentGeneration = 2 }, 0));
        Assert.Null(cache.Find(token, "owner", login, scope with { File = scope.File with { KeyEpoch = 2 } }, 0));
        Assert.Null(cache.Find(token, "owner", login, scope, 1));
        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Null(cache.Find(token, "owner", login, scope, 0));
        Assert.NotEqual(token, cache.Open("owner", login, scope, () => [Chunk()]));
    }

    [Fact]
    public void SlidingIdleNeverExtendsTheAbsoluteLifetime()
    {
        var clock = new TestClock();
        var cache = new V8PinnedFileReadEndpoints.ReadLeaseCache(clock);
        Guid login = Guid.NewGuid();
        var scope = NewScope();
        var token = Assert.IsType<Guid>(cache.Open("owner", login, scope, () => [Chunk()]));
        for (int i = 0; i < 26; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(9));
            Assert.Equal(Chunk(), cache.Find(token, "owner", login, scope, 0));
        }
        clock.Advance(TimeSpan.FromMinutes(6));
        Assert.Null(cache.Find(token, "owner", login, scope, 0));
    }

    [Fact]
    public void BoundedHandleAndReferenceBudgetsRecoverOnlyAfterExpiry()
    {
        var clock = new TestClock();
        var cache = new V8PinnedFileReadEndpoints.ReadLeaseCache(clock);
        Guid login = Guid.NewGuid();
        for (int i = 0; i < 128; i++)
            Assert.NotNull(cache.Open("owner", login, NewScope(), () => [Chunk()]));
        Assert.Null(cache.Open("owner", login, NewScope(), () => throw new InvalidOperationException("Capacity exhausted")));
        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.NotNull(cache.Open("owner", login, NewScope(), () => [Chunk()]));

        clock.Advance(TimeSpan.FromMinutes(10));
        var many = Enumerable.Range(0, V8PinnedFileReader.MaxManifestChunks).Select(Chunk).ToArray();
        for (int i = 0; i < 4; i++)
            Assert.NotNull(cache.Open("owner", login, NewScope(), () => many));
        Assert.Null(cache.Open("owner", login, NewScope(), () => throw new InvalidOperationException("Reference capacity exhausted")));
        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.NotNull(cache.Open("owner", login, NewScope(), () => [Chunk()]));
    }

    [Fact]
    public void InvalidGeometryNeverReceivesALease()
    {
        var cache = new V8PinnedFileReadEndpoints.ReadLeaseCache(new TestClock());
        Guid login = Guid.NewGuid();
        Assert.Null(cache.Open("owner", login, NewScope(), () => []));
        Assert.Null(cache.Open("owner", login, NewScope(), () => [Chunk(1)]));
        Assert.Null(cache.Open("owner", login, NewScope(), () => [Chunk() with { Length = 0 }]));
    }
}
