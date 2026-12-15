using System.Net;
using CistaNAS.Client.Services;

namespace CistaNAS.Tests;

public sealed class PreviewReadAheadTests
{
    [Fact]
    public async Task VideoReadAheadRevalidatesAfterAbsoluteTtlEvenWhenRecentlyRead()
    {
        var clock = new FakeClock();
        int requests = 0;
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(500_000, (buffer, _, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            if (++requests == 2) throw new HttpRequestException("generation changed", null, HttpStatusCode.Conflict);
            buffer.Span.Fill(14);
            return ValueTask.FromResult(buffer.Length);
        }, null, default, readAheadBytes: 128 * 1024, readAheadLifetime: TimeSpan.FromSeconds(1), timeProvider: clock);
        byte[] b = new byte[4096];
        await stream.ReadExactlyAsync(b);
        clock.Advance(TimeSpan.FromMilliseconds(950));
        await stream.ReadExactlyAsync(b);
        Assert.Equal(1, requests);
        clock.Advance(TimeSpan.FromMilliseconds(60));
        var error = await Assert.ThrowsAsync<HttpRequestException>(async () => await stream.ReadExactlyAsync(b));
        Assert.Equal(HttpStatusCode.Conflict, error.StatusCode);
        Assert.Equal(2, requests);
        Assert.Equal(8192, stream.Position);
    }

    [Theory]
    [InlineData("0", 0)]
    [InlineData("725", 725)]
    [InlineData("9000", 2000)]
    [InlineData("-1", 0)]
    [InlineData("invalid", 1000)]
    public void VideoReadAheadTtlIsConfigurableAndBounded(string setting, int expectedMs)
        => Assert.Equal(TimeSpan.FromMilliseconds(expectedMs), RemoteFilePreviewService.VideoReadAheadLifetime(setting));

    private sealed class FakeClock : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public void Advance(TimeSpan duration) => _ticks += duration.Ticks;
    }

    [Fact]
    public async Task VideoReadAheadCombinesSmallReadsAndNeverReusesDataAfterSeek()
    {
        var requests = new List<(long Offset, int Count)>();
        bool locked = false;
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(500_000, (buffer, offset, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            if (locked) throw new HttpRequestException("volume locked", null, HttpStatusCode.Locked);
            requests.Add((offset, buffer.Length));
            for (int i = 0; i < buffer.Length; i++) buffer.Span[i] = (byte)((offset + i) % 251);
            return ValueTask.FromResult(buffer.Length);
        }, null, default, readAheadBytes: 128 * 1024);
        var small = new byte[4096];
        for (int i = 0; i < 32; i++)
        {
            await stream.ReadExactlyAsync(small);
            Assert.Equal((byte)((4096L * i) % 251), small[0]);
            Assert.Equal((byte)((4096L * i + 4095) % 251), small[^1]);
        }
        Assert.Equal((0L, 128 * 1024), Assert.Single(requests));

        stream.Seek(499_990, SeekOrigin.Begin);
        Assert.Equal(10, await stream.ReadAsync(small));
        Assert.Equal((499_990L, 10), requests[1]);
        Assert.Equal(0, await stream.ReadAsync(small));

        stream.Seek(1_000, SeekOrigin.Begin);
        await stream.ReadExactlyAsync(small);
        stream.DiscardReadAhead();
        locked = true;
        var failure = await Assert.ThrowsAsync<HttpRequestException>(async () => { await stream.ReadAsync(small); });
        Assert.Equal(HttpStatusCode.Locked, failure.StatusCode);
        Assert.Equal(5_096, stream.Position);
    }

    [Fact]
    public async Task SupersededSeekCancelsAnOldReadAndReturnsOnlyNewPositionBytes()
    {
        bool reached = false;
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(1_000_000, async (buffer, offset, ct) =>
        {
            if (offset == 0) { reached = true; await Task.Delay(Timeout.InfiniteTimeSpan, ct); }
            buffer.Span.Fill(22);
            return buffer.Length;
        }, null, default, readAheadBytes: 128 * 1024);
        Task<int> oldRead = stream.ReadAsync(new byte[4096]).AsTask();
        Assert.True(reached);
        stream.Seek(300_000, SeekOrigin.Begin);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => { await oldRead.WaitAsync(TimeSpan.FromSeconds(3)); });
        var newRead = new byte[4096];
        await stream.ReadExactlyAsync(newRead);
        Assert.All(newRead, b => Assert.Equal(22, b));
        Assert.Equal(304_096, stream.Position);
    }
}
