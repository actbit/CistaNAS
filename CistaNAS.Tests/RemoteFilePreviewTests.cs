using System.Runtime.InteropServices;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.FileSystem;
using CistaNAS.Shared.Crypto;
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

    [Theory]
    [InlineData(16L)]
    [InlineData(null)]
    public async Task UnmountedPlainPreviewRejectsAnUnverifiableTotalLengthOnFirstRead(long? totalLength)
    {
        using var handler = new PreviewHandler(totalLength);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://unit.test") };
        using var preview = new RemoteFilePreviewService(new CistaNasApiClient(http), "docs", null);
        using var stream = await preview.OpenStreamAsync("movies/clip.mp4", default);
        Assert.Equal(8, stream.Length);
        stream.Seek(5, SeekOrigin.Begin);
        byte[] bytes = [42, 42, 42];
        await Assert.ThrowsAsync<IOException>(async () => { await stream.ReadAsync(bytes); });
        Assert.Equal(new byte[] { 42, 42, 42 }, bytes);
        Assert.Equal(5, stream.Position);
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

    [Theory]
    [InlineData(1)] // Authenticate the first chunk before deriving the file key.
    [InlineData(2)] // Validate the chunk being read (including a cached chunk).
    public async Task ClosingE2eePreviewCancelsPendingChunkHash(int delayedRequest)
    {
        const int chunkSize = 4096;
        const string name = "clip.mp4";
        using var keys = new E2eeKeyRing(RandomNumberGenerator.GetBytes(E2eeCrypto.MasterKeySize));
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = keys.DeriveFileKey(salt);
        byte[] encrypted;
        try { encrypted = keys.EncryptChunk([1, 2, 3], fileKey, "file", 0, 0, 0, salt, true); }
        finally { CryptographicOperations.ZeroMemory(fileKey); }
        var entry = new E2eeFileEntry
        {
            FileId = "file", EncryptedName = keys.EncryptName(name), EncryptedLength = encrypted.Length,
            ChunkCount = 1, CreatedAt = DateTimeOffset.UnixEpoch, ModifiedAt = DateTimeOffset.UnixEpoch,
        };

        using var handler = new DelayedHashHandler(entry, encrypted, delayedRequest);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://unit.test"), Timeout = Timeout.InfiniteTimeSpan };
        var api = new CistaNasApiClient(http);
        using var preview = new RemoteFilePreviewService(api, "docs", new E2eeFileSystem(api, "docs", chunkSize, keys));
        using Stream stream = await preview.OpenStreamAsync(name, default);
        // LibVLC reads on a worker. Disposing the stream models closing the preview on the UI thread.
        Task<int> read = Task.Run(() => stream.Read(new byte[3], 0, 3));
        Task? close = null;
        TimeSpan bound = TimeSpan.FromSeconds(5);
        try
        {
            await handler.Waiting.Task.WaitAsync(bound);
            close = Task.Run(stream.Dispose);
            await close.WaitAsync(bound);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => { await read.WaitAsync(bound); });
        }
        finally
        {
            // Let the fake response finish if the regression reappears, so the test never hangs.
            handler.Release.TrySetResult();
            if (close is not null) await close.WaitAsync(bound);
            try { await read.WaitAsync(bound); }
            catch (OperationCanceledException) { }
        }
    }

    [Fact]
    public async Task E2eeHandleCloseDoesNotPostBackToBlockedViewerContext()
    {
        const int chunkSize = 4096;
        const string name = "clip.mp4";
        using var keys = new E2eeKeyRing(RandomNumberGenerator.GetBytes(E2eeCrypto.MasterKeySize));
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = keys.DeriveFileKey(salt);
        byte[] encrypted;
        try { encrypted = keys.EncryptChunk([1, 2, 3], fileKey, "file", 0, 0, 0, salt, true); }
        finally { CryptographicOperations.ZeroMemory(fileKey); }
        var entry = new E2eeFileEntry
        {
            FileId = "file", EncryptedName = keys.EncryptName(name), EncryptedLength = encrypted.Length,
            ChunkCount = 1, CreatedAt = DateTimeOffset.UnixEpoch, ModifiedAt = DateTimeOffset.UnixEpoch,
        };

        using var handler = new DelayedHashHandler(entry, encrypted, 1);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://unit.test") };
        using var fs = new E2eeFileSystem(new CistaNasApiClient(http), "docs", chunkSize, keys);
        await using var handle = await fs.OpenFileAsync(name);
        TimeSpan bound = TimeSpan.FromSeconds(5);
        Task<int> read = Task.Run(async () => await handle.ReadAsync(new byte[3], 0));
        var context = new RecordingContext();
        Task? close = null;
        try
        {
            await handler.Waiting.Task.WaitAsync(bound);
            var original = SynchronizationContext.Current;
            SynchronizationContext.SetSynchronizationContext(context);
            try { close = handle.DisposeAsync().AsTask(); }
            finally { SynchronizationContext.SetSynchronizationContext(original); }
            Assert.False(close.IsCompleted);
        }
        finally { handler.Release.TrySetResult(); }

        Assert.Equal(3, await read.WaitAsync(bound));
        await close!.WaitAsync(bound);
        Assert.Equal(0, context.PostCount);
    }

    private sealed class RecordingContext : SynchronizationContext
    {
        private int _postCount;
        public int PostCount => Volatile.Read(ref _postCount);

        public override void Post(SendOrPostCallback callback, object? state)
        {
            Interlocked.Increment(ref _postCount);
            // Let the callback run so the regression fails promptly instead of hanging the test.
            ThreadPool.QueueUserWorkItem(_ => callback(state));
        }
    }

    private sealed class DelayedHashHandler(E2eeFileEntry entry, byte[] chunk, int delayedRequest) : HttpMessageHandler
    {
        private int _hashRequests;
        public TaskCompletionSource Waiting { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            switch (path)
            {
                case "/api/v1/e2ee/docs/entries":
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = JsonContent.Create(new E2eeListEntriesResponse { Files = [entry] })
                    };
                case "/api/v1/e2ee/docs/download-chunk/file/0":
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(chunk) };
                case "/api/v1/e2ee/docs/chunk-hash/file/0":
                    if (Interlocked.Increment(ref _hashRequests) == delayedRequest)
                    {
                        Waiting.TrySetResult();
                        await Release.Task.WaitAsync(ct);
                    }
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = JsonContent.Create(new { hash = Convert.ToHexString(SHA256.HashData(chunk)), revision = 0 })
                    };
                default:
                    throw new InvalidOperationException($"Unexpected preview request: {path}");
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LibVlcDecodesFfmpegVideoFromTheSeekablePreviewStream(bool webm)
    {
        using var vlc = DesktopVideoRuntime.Create("--avcodec-hw=none", "--no-audio");
        byte[] sample = Convert.FromBase64String(webm ? WebmClip : Mp4Clip);
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(sample.Length, (buffer, offset, _) =>
        {
            sample.AsSpan((int)offset, buffer.Length).CopyTo(buffer.Span);
            return ValueTask.FromResult(buffer.Length);
        }, null, default);
        using var input = new StreamMediaInput(stream);
        using var media = new Media(vlc, input);

        using var player = new MediaPlayer(vlc);
        const int pitch = 128;
        const int slots = 8;
        nint allocation = Marshal.AllocHGlobal(pitch * 32 * slots + 31);
        nint aligned = (nint)((allocation.ToInt64() + 31) & ~31L);
        var firstFrame = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int next = -1;
        MediaPlayer.LibVLCVideoLockCb acquire = (_, planes) =>
        {
            var frame = aligned + (Interlocked.Increment(ref next) % slots) * pitch * 32;
            Marshal.WriteIntPtr(planes, frame);
            return frame;
        };
        MediaPlayer.LibVLCVideoDisplayCb display = (_, _) => firstFrame.TrySetResult();
        player.SetVideoFormat("RV32", 32, 32, pitch);
        player.SetVideoCallbacks(acquire, null, display);
        player.EncounteredError += (_, _) => firstFrame.TrySetException(new InvalidOperationException("LibVLC reported a playback error."));
        try
        {
            Assert.True(player.Play(media));
            await firstFrame.Task.WaitAsync(TimeSpan.FromSeconds(15));
        }
        finally
        {
            player.Stop();
            GC.KeepAlive(acquire);
            GC.KeepAlive(display);
            Marshal.FreeHGlobal(allocation);
        }
    }

    private sealed class PreviewHandler(long? totalLength = 8) : HttpMessageHandler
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
            content.Headers.ContentRange = totalLength is long length
                ? new System.Net.Http.Headers.ContentRangeHeaderValue(5, 7, length)
                : new System.Net.Http.Headers.ContentRangeHeaderValue(5, 7);
            var response = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = content };
            response.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue("\"preview-v1\"");
            return Task.FromResult(response);
        }
    }

    // FFmpeg testsrc2, 32×32 at 8 fps for one second, no audio.
    private const string Mp4Clip = "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAOQbW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAAA+gAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAArt0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAA+gAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAACAAAAAgAAAAAAAkZWR0cwAAABxlbHN0AAAAAAAAAAEAAAPoAAAQAAABAAAAAAIzbWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAABAAAAAQABVxAAAAAAALWhkbHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRlb0hhbmRsZXIAAAAB3m1pbmYAAAAUdm1oZAAAAAEAAAAAAAAAAAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAAAZ5zdGJsAAAAvnN0c2QAAAAAAAAAAQAAAK5hdmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAACAAIABIAAAASAAAAAAAAAABFUxhdmM2MS4xOS4xMDEgbGlieDI2NAAAAAAAAAAAAAAAGP//AAAANGF2Y0MBZAAK/+EAF2dkAAqs2UlsBEAAAAMAQAAABAPEiWWAAQAGaOvjyyLA/fj4AAAAABBwYXNwAAAAAQAAAAEAAAAUYnRydAAAAAAAACyoAAAAAAAAABhzdHRzAAAAAAAAAAEAAAAIAAAIAAAAABRzdHNzAAAAAAAAAAEAAAABAAAASGN0dHMAAAAAAAAABwAAAAEAABAAAAAAAQAAGAAAAAABAAAIAAAAAAEAACAAAAAAAgAACAAAAAABAAAYAAAAAAEAAAgAAAAAHHN0c2MAAAAAAAAAAQAAAAEAAAAIAAAAAQAAADRzdHN6AAAAAAAAAAAAAAAIAAAEbgAAAE4AAAANAAAAVwAAAD0AAAAVAAAAFgAAAA0AAAAUc3RjbwAAAAAAAAABAAADwAAAAGF1ZHRhAAAAWW1ldGEAAAAAAAAAIWhkbHIAAAAAAAAAAG1kaXJhcHBsAAAAAAAAAAAAAAAALGlsc3QAAAAkqXRvbwAAABxkYXRhAAAAAQAAAABMYXZmNjEuNy4xMDMAAAAIZnJlZQAABZ1tZGF0AAACrQYF//+p3EXpvebZSLeWLNgg2SPu73gyNjQgLSBjb3JlIDE2NCByMzEwOCAzMWUxOWY5IC0gSC4yNjQvTVBFRy00IEFWQyBjb2RlYyAtIENvcHlsZWZ0IDIwMDMtMjAyMyAtIGh0dHA6Ly93d3cudmlkZW9sYW4ub3JnL3gyNjQuaHRtbCAtIG9wdGlvbnM6IGNhYmFjPTEgcmVmPTMgZGVibG9jaz0xOjA6MCBhbmFseXNlPTB4MzoweDExMyBtZT1oZXggc3VibWU9NyBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1peGVkX3JlZj0xIG1lX3JhbmdlPTE2IGNocm9tYV9tZT0xIHRyZWxsaXM9MSA4eDhkY3Q9MSBjcW09MCBkZWFkem9uZT0yMSwxMSBmYXN0X3Bza2lwPTEgY2hyb21hX3FwX29mZnNldD0tMiB0aHJlYWRzPTEgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRfdGhyZWFkcz0wIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJhPTAgYmZyYW1lcz0zIGJfcHlyYW1pZD0yIGJfYWRhcHQ9MSBiX2JpYXM9MCBkaXJlY3Q9MSB3ZWlnaHRiPTEgb3Blbl9nb3A9MCB3ZWlnaHRwPTIga2V5aW50PTI1MCBrZXlpbnRfbWluPTggc2NlbmVjdXQ9NDAgaW50cmFfcmVmcmVzaD0wIHJjX2xvb2thaGVhZD00MCByYz1jcmYgbWJ0cmVlPTEgY3JmPTIzLjAgcWNvbXA9MC42MCBxcG1pbj0wIHFwbWF4PTY5IHFwc3RlcD00IGlwX3JhdGlvPTEuNDAgYXE9MToxLjAwAIAAAAG5ZYiEAJ/ZZ0xH13egtNybB1mdgQ52Bmym27xMvl96pLmmYpoLT+LcXbeGLlj8ZPJDUhwahm3rBZKkV+aQRi8jCBcIRTqYnPbVacBFciM8aREBIicw48PLUoUbbItMz9wY3dPTZTRRyaNbEsNcslmdQszkTfRAdte6P85RnxSqFENHMxjf4R/owr5pjXmq9ihSbJKKYuaxRbc9QJDxzuaSsmPBqBE1zpjKz3wA1dWwWeRAr11T4XZYdO14f1QVxaVXpI5EyCY/cml9rAn4gnjxcvxlEz6e+hCs0XoJNf3BKU5uPDtNFPUAvxpOnu5HR6m55pdnnsFMauDrD05Ar5+5kyc6siKsuf7N8pf1Dbm3fXcvPfJqHXHsFWbsLdajjS+525jwlzLbdYEL3GJqhCN+d7Ev8/6mZUFtekL4b2ZFs7d2YW2BKCJl/Q/5YtII0/FRXt6hOWQH/wi+1oGs8F8I/H54519wowOBDiGTfVITrp87wQu/LKb+JqDxixBnDEDNHVVY2EZWAJGSLp3yiSgiWWFcwCNB37Rr272UDdCuEOKVYR0MxQZsM1vf1zUgitPbin3TK5khMiE9AAAASkGaImxJ/7u6YNE2NhYZsKlTln9/Rb+wKzuQFKuzaM8MP+Uox9oO5n3xU3jpsthekYME2iNcJYWSjti36QcA0liqOWNPSffUPNSsAAAACQGeQXkd//VmiQAAAFNBmkU8IZMphEftQFDt0iqe9OoddbWwhWTEf+XclG6q+gdZL61K2wBDVrcGIVBXrDmGZKN7YvQmDZM3j/NlCGqRDqMOPgBiVnLHF3R4Ujh5ddMEHQAAADlBnmNqU8Z//qNTUj1jpM88sKCL/yzmm9UZBLTmnjM0WLQX+qVzO+TRPS5Et5P7/3bjBcepf5pJd0EAAAARAZ6Eakd//uOk6yPFywXoXIEAAAASQZqHSahBaJlMFPHf5XhO7+3vAAAACQGepmpHf/TlpQ==";
    private const string WebmClip = "GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQJChYECGFOAZwEAAAAAAAUWEU2bdLpNu4tTq4QVSalmU6yBoU27i1OrhBZUrmtTrIHWTbuMU6uEElTDZ1OsggEjTbuMU6uEHFO7a1OsggUA7AEAAAAAAABZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVSalmsCrXsYMPQkBNgIxMYXZmNjEuNy4xMDNXQYxMYXZmNjEuNy4xMDNEiYhAj0AAAAAAABZUrmvIrgEAAAAAAAA/14EBc8WIsPeXE4/aR2OcgQAitZyDdW5kiIEAhoVWX1ZQOYOBASPjg4QHc1lA4JCwgSC6gSCagQJVsIRVuYEBElTDZ0B/c3OfY8CAZ8iZRaOHRU5DT0RFUkSHjExhdmY2MS43LjEwM3Nz2mPAi2PFiLD3lxOP2kdjZ8ilRaOHRU5DT0RFUkSHmExhdmM2MS4xOS4xMDEgbGlidnB4LXZwOWfIoUWjiERVUkFUSU9ORIeTMDA6MDA6MDEuMDAwMDAwMDAwAB9DtnVDUueBAKNCHIEAAICCSYNCAAHwAfYAOCQcGEoAAkBvsXr/SaM9V0/RXT+n6RdP0b68fBexew+vqXug4fwnh7qgAAB+8pR/N0T3VLQA0wVYOT2L/o5UGWIQaPct3EnlwgrhY4YXTRqXnOTa0o19bSb7Gh0VKeDhC5PTqkhRh/OYUUDcjcy/7Xyf1aXTKr6p87E/BftacR+qdFsU2cDG9f3VRWPKBE6kDsRvU8UzsrQNPsOoKmy+bz1E/2w/jB8fEgtlwFD8Y/zk8JJwWpKqd80g8iPMqDFUp14h5X628X1nvVUiAkL8F/ytie44l8HNH//+a3HGUCgRXM73eIktmvbZ3SUJTR2va98T3SAWEAh1Ea4wOPKmvo5yqhZsz4ldsu0iVpAx+bTcsvtm/BZm4fd4PlVimwYluvqdFuv0H1la0iMeBooy+UPciZK0a2xcZXBg0AZojpsHfXeY5r9xMJHpXp9GVHsR+Z4Tu5Cp+2kRVL7z+GoSmnLuzKQAkw80sG71rX/I6TPezu45Lemd1cgUxvxXe3VtKHgGlPADxT7/6LhH9TClnfi77kUg/xNlvineymkMHH3NNctjm7gvO/PZbbFXz/T//ThqTv8zFfvPkUHJ9qK7C5q1gkCS3FToDkMq5rQKsP1RzwGz1ZCIoicblKgkUxn7z8Ldy0O80FhOSbBxQMm+s+RJghu7UBwD6CsM6nZ/mfHD5DYR9lXmZOd9Uot8gKOUgQB9AIYAQJKcEFAAAANgAAB1LICjv4EA+gCGAECSnCBO4AADYAAAfV0/02dxA+gKWukMuHCf/+mUKDcP75sLgyr3ERcu8nsx6Dsd+DZjCUUuZozpcKO1gQF3AIYAQJKcMFAAAANgAAB9Te7v/9zT9/eNnb9+7pwLY12PGDTlo3N33aiQZNl13Io5HgCjxIEB9ACGAECSnDhNQAADYAAAfSmmaISk7AHpqf7NfdGj6XSn+ipRARvBz4z30dJ4zPBt9Ag9D/4zPK49MSAiStTslwsAo6SBAnEAhgBAkpw4UAAAA2AAAH0oN3T/Irml4UVfH47SoszP2ACjk4EC7gCGAECSnDhO4AADYAAAQ0Cjn4EDawCGAECSnDhQAAADYAAAfqh1lwAo/nczsfr0OLwcU7trkbuPs4EAt4r3gQHxggGo8IED";
}
