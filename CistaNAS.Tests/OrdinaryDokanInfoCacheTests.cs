using CistaNAS.Client;
using CistaNAS.Client.Api;
namespace CistaNAS.Tests;

public class OrdinaryDokanInfoCacheTests
{
    [Fact]
    public void PositiveMetadataExpiresAndDoesNotAliasCase()
    {
        var clock = new ManualClock();
        var cache = new CistaNasFileSystem.OrdinaryInfoCache(clock);
        Assert.False(cache.TryGet("A.txt", out _, out long generation, out long started));
        var record = Record("A.txt", 123);
        cache.Publish("A.txt", record, generation, started);
        Assert.True(cache.TryGet("A.txt", out var cached, out _, out _));
        Assert.Equal(123, cached!.Length);
        Assert.False(cache.TryGet("a.txt", out _, out _, out _));
        clock.Advance(500);
        Assert.False(cache.TryGet("A.txt", out _, out _, out _));
    }

    [Fact]
    public void InvalidationFencesInFlightLoad()
    {
        var clock = new ManualClock();
        var cache = new CistaNasFileSystem.OrdinaryInfoCache(clock);
        Assert.False(cache.TryGet("report.txt", out _, out long stale, out long before));
        cache.Invalidate();
        cache.Publish("report.txt", Record("report.txt", 10), stale, before);
        Assert.False(cache.TryGet("report.txt", out _, out long current, out long started));
        cache.Publish("report.txt", Record("report.txt", 20), current, started);
        Assert.True(cache.TryGet("report.txt", out var cached, out _, out _));
        Assert.Equal(20, cached!.Length);
    }

    [Fact]
    public void SlowOrOvertakenLookupDoesNotRefreshCache()
    {
        var clock = new ManualClock();
        var cache = new CistaNasFileSystem.OrdinaryInfoCache(clock);
        cache.TryGet("report.txt", out _, out long generation, out long older);
        clock.Advance(200);
        cache.TryGet("report.txt", out _, out _, out long newer);
        cache.Publish("report.txt", Record("report.txt", 20), generation, newer);
        cache.Publish("report.txt", Record("report.txt", 10), generation, older);
        Assert.True(cache.TryGet("report.txt", out var cached, out _, out _));
        Assert.Equal(20, cached!.Length);
        clock.Advance(600);
        cache.Publish("report.txt", Record("report.txt", 10), generation, older);
        Assert.False(cache.TryGet("report.txt", out _, out _, out _));
    }


    [Fact]
    public void AttributeSelectionPrefersExactCaseAndRejectsAmbiguousFallback()
    {
        FileMetadata[] entries = [Record("note.txt", 4100), Record("Note.txt", 4097)];
        var exact = CistaNasFileSystem.FindOrdinaryAttributeEntry(entries, "Note.txt", out bool ambiguous);
        Assert.False(ambiguous);
        Assert.Equal(4097, exact!.Length);
        exact = CistaNasFileSystem.FindOrdinaryAttributeEntry(entries, "note.txt", out ambiguous);
        Assert.False(ambiguous);
        Assert.Equal(4100, exact!.Length);
        Assert.Null(CistaNasFileSystem.FindOrdinaryAttributeEntry(entries, "NOTE.txt", out ambiguous));
        Assert.True(ambiguous);
        var fallback = CistaNasFileSystem.FindOrdinaryAttributeEntry([entries[0]], "NOTE.txt", out ambiguous);
        Assert.False(ambiguous);
        Assert.Equal(4100, fallback!.Length);
    }

    private static FileMetadata Record(string name, long length) => new()
    {
        EntryId = Guid.NewGuid(), Name = name, Length = length,
        CreatedAt = DateTimeOffset.UnixEpoch, ModifiedAt = DateTimeOffset.UnixEpoch
    };

    private sealed class ManualClock : TimeProvider
    {
        private long _tick;
        public override long TimestampFrequency => 1_000;
        public override long GetTimestamp() => _tick;
        public void Advance(long milliseconds) => _tick += milliseconds;
    }
}
