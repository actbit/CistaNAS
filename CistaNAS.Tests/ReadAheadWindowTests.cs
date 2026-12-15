using CistaNAS.Client.Api;

namespace CistaNAS.Tests;

public sealed class ReadAheadWindowTests
{
    [Fact]
    public void HitsDoNotExtendAbsoluteTtlAndExpiredBytesAreWiped()
    {
        var clock = new ManualTime();
        var window = new ReadAheadWindow(TimeSpan.FromSeconds(1), clock);
        byte[] data = [1, 2, 3, 4];
        byte[] target = new byte[2];
        window.Replace(data, 20, data.Length);
        clock.Elapsed = TimeSpan.FromMilliseconds(900);
        Assert.Equal(2, window.CopyAvailable(21, target));
        Assert.Equal(new byte[] { 2, 3 }, target);
        clock.Elapsed = TimeSpan.FromSeconds(1);
        Assert.Equal(0, window.CopyAvailable(21, target));
        Assert.All(data, value => Assert.Equal(0, value));
    }

    [Fact]
    public void FullRangeAndStreamSemanticsShareTheSameWindow()
    {
        var window = new ReadAheadWindow(TimeSpan.FromSeconds(1), new ManualTime());
        byte[] first = [1, 2, 3, 4];
        byte[] second = [5, 6, 7, 8];
        byte[] target = [99, 99, 99];
        window.Replace(first, 0, first.Length);
        Assert.Equal(0, window.CopyAvailable(2, target, requireFull: true));
        Assert.Equal(new byte[] { 99, 99, 99 }, target);
        window.Replace(second, 4, second.Length);
        Assert.All(first, value => Assert.Equal(0, value));
        Assert.Equal(2, window.CopyAvailable(6, target, clearWhenConsumed: true));
        Assert.Equal(new byte[] { 7, 8, 99 }, target);
        Assert.All(second, value => Assert.Equal(0, value));
        Assert.Equal(0, window.CopyAvailable(5, target));
    }

    private sealed class ManualTime : TimeProvider
    {
        public TimeSpan Elapsed { get; set; }
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Elapsed.Ticks;
    }
}
