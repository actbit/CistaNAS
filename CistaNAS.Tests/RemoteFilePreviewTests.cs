using System.Net;
using System.Net.Http.Json;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using LibVLCSharp.Shared;

namespace CistaNAS.Tests;

public sealed class RemoteFilePreviewTests
{
    [Fact]
    public async Task UnmountedPlainPreviewListsFilesAndRequestsExactRanges()
    {
        using var handler = new PreviewHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://unit.test") };
        using var preview = new RemoteFilePreviewService(new CistaNasApiClient(http), "docs", null);
        var directory = Assert.Single(await preview.ListAsync("", default));
        Assert.True(directory.IsFolder);
        var file = Assert.Single(await preview.ListAsync(directory.RelativePath, default));
        Assert.Equal("clip.mp4", file.Name);
        using var stream = await preview.OpenStreamAsync(file.RelativePath, default);
        Assert.Equal(8, stream.Length);
        stream.Seek(-3, SeekOrigin.End);
        var bytes = new byte[3];
        await stream.ReadExactlyAsync(bytes);
        Assert.Equal(new byte[] { 5, 6, 7 }, bytes);
        Assert.Equal(0, await stream.ReadAsync(bytes));
        Assert.Equal("bytes=5-7", handler.Range);
    }

    [Fact]
    public async Task PreviewRangeStreamBoundsReadsAndHonorsCancellation()
    {
        using var lifetime = new CancellationTokenSource();
        int largestRead = 0, disposeCount = 0;
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(2_000_000, (buffer, _, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            largestRead = Math.Max(largestRead, buffer.Length);
            return ValueTask.FromResult(buffer.Length);
        }, () => disposeCount++, lifetime.Token);
        var destination = new byte[750_000];
        Assert.Equal(512 * 1024, await stream.ReadAsync(destination));
        Assert.Equal(512 * 1024, largestRead);
        lifetime.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => { await stream.ReadAsync(destination); });
        stream.Dispose();
        Assert.Equal(1, disposeCount);
    }

    [Fact]
    public async Task LibVlcParsesMp4FromTheSameSeekablePreviewStream()
    {
        Core.Initialize();
        using var vlc = new LibVLC("--no-plugins-cache");
        byte[] sample = Convert.FromBase64String(Clip);
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(sample.Length, (buffer, offset, _) =>
        {
            sample.AsSpan((int)offset, buffer.Length).CopyTo(buffer.Span);
            return ValueTask.FromResult(buffer.Length);
        }, null, default);
        using var input = new StreamMediaInput(stream);
        using var media = new Media(vlc, input);
        Assert.Equal(MediaParsedStatus.Done, await media.Parse(MediaParseOptions.ParseLocal, 10000));
        Assert.Contains(media.Tracks, track => track.TrackType == TrackType.Video);
    }

    private sealed class PreviewHandler : HttpMessageHandler
    {
        public string? Range { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            if (req.RequestUri!.AbsolutePath == "/api/v1/files/docs/")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new
                    {
                        files = new[] { new { name = "movies/clip.mp4", length = 8, createdAt = DateTimeOffset.UnixEpoch, modifiedAt = DateTimeOffset.UnixEpoch } }
                    })
                });
            Assert.Equal(HttpMethod.Get, req.Method);
            Assert.Equal("/api/v1/files/docs/movies/clip.mp4", Uri.UnescapeDataString(req.RequestUri.AbsolutePath));
            Range = req.Headers.Range?.ToString();
            var content = new ByteArrayContent([5, 6, 7]);
            content.Headers.ContentRange = new System.Net.Http.Headers.ContentRangeHeaderValue(5, 7, 8);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = content });
        }
    }

    // A synthetic blue 32×32 H.264 clip; generated locally, not user media.
    private const string Clip = "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAANdbW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAAAlgAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAoh0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAAlgAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAACAAAAAgAAAAAAAkZWR0cwAAABxlbHN0AAAAAAAAAAEAAAJYAAAQAAABAAAAAAIAbWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAAoAAAAGABVxAAAAAAALWhkbHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRlb0hhbmRsZXIAAAABq21pbmYAAAAUdm1oZAAAAAEAAAAAAAAAAAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAAAWtzdGJsAAAAv3N0c2QAAAAAAAAAAQAAAK9hdmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAACAAIABIAAAASAAAAAAAAAABFUxhdmM2MS4xOS4xMDEgbGlieDI2NAAAAAAAAAAAAAAAGP//AAAANWF2Y0MBZAAK/+EAGGdkAAqs2UlsBEAAAAMAQAAAAwKDxIllgAEABmjr48siwP34+AAAAAAQcGFzcAAAAAEAAAABAAAAFGJ0cnQAAAAAAAAmzQAAAAAAAAAYc3R0cwAAAAAAAAABAAAAAwAACAAAAAAUc3RzcwAAAAAAAAABAAAAAQAAAChjdHRzAAAAAAAAAAMAAAABAAAQAAAAAAEAABgAAAAAAQAACAAAAAAcc3RzYwAAAAAAAAABAAAAAQAAAAMAAAABAAAAIHN0c3oAAAAAAAAAAAAAAAMAAALQAAAADQAAAAwAAAAUc3RjbwAAAAAAAAABAAADjQAAAGF1ZHRhAAAAWW1ldGEAAAAAAAAAIWhkbHIAAAAAAAAAAG1kaXJhcHBsAAAAAAAAAAAAAAAALGlsc3QAAAAkqXRvbwAAABxkYXRhAAAAAQAAAABMYXZmNjEuNy4xMDMAAAAIZnJlZQAAAvFtZGF0AAACrQYF//+p3EXpvebZSLeWLNgg2SPu73gyNjQgLSBjb3JlIDE2NCByMzEwOCAzMWUxOWY5IC0gSC4yNjQvTVBFRy00IEFWQyBjb2RlYyAtIENvcHlsZWZ0IDIwMDMtMjAyMyAtIGh0dHA6Ly93d3cudmlkZW9sYW4ub3JnL3gyNjQuaHRtbCAtIG9wdGlvbnM6IGNhYmFjPTEgcmVmPTMgZGVibG9jaz0xOjA6MCBhbmFseXNlPTB4MzoweDExMyBtZT1oZXggc3VibWU9NyBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1peGVkX3JlZj0xIG1lX3JhbmdlPTE2IGNocm9tYV9tZT0xIHRyZWxsaXM9MSA4eDhkY3Q9MSBjcW09MCBkZWFkem9uZT0yMSwxMSBmYXN0X3Bza2lwPTEgY2hyb21hX3FwX29mZnNldD0tMiB0aHJlYWRzPTEgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRfdGhyZWFkcz0wIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJhPTAgYmZyYW1lcz0zIGJfcHlyYW1pZD0yIGJfYWRhcHQ9MSBiX2JpYXM9MCBkaXJlY3Q9MSB3ZWlnaHRiPTEgb3Blbl9nb3A9MCB3ZWlnaHRwPTIga2V5aW50PTI1MCBrZXlpbnRfbWluPTUgc2NlbmVjdXQ9NDAgaW50cmFfcmVmcmVzaD0wIHJjX2xvb2thaGVhZD00MCByYz1jcmYgbWJ0cmVlPTEgY3JmPTIzLjAgcWNvbXA9MC42MCBxcG1pbj0wIHFwbWF4PTY5IHFwc3RlcD00IGlwX3JhdGlvPTEuNDAgYXE9MToxLjAwAIAAAAAbZYiEABH//ufj/AptfMRxOnYY+vfW12z78G+BAAAACUGaImxD//6rgAAAAAgBnkF5D/9EQQ==";
}
