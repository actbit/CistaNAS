using System.Collections.Concurrent;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

public sealed class PickerInterruptedTransferTests
{
    [Theory]
    [InlineData("switch")]
    [InlineData("switch-late-read")]
    [InlineData("cancel")]
    [InlineData("provider-error")]
    public async Task InterruptedAfterFirstChunk_DoesNotPublishPartialUpload(string interruption)
    {
        var simulated = new FakeE2eeServer();
        using var traffic = new Recorder(simulated);
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer(), traffic);
        app.Session.ConfigureServer("https://first.invalid");
        app.Session.SetToken("dummy-first");
        app.E2ee.StoreKey("vol", RandomNumberGenerator.GetBytes(32), 1024);
        var vm = new FileBrowserViewModel(app, new VolumeListItem { Name = "vol", EncryptionMode = "e2ee" });
        using var cancellation = new CancellationTokenSource();
        var source = new InterruptedSource(interruption == "switch-late-read");
        var upload = vm.PickAndUploadAsync(() => Task.FromResult<FileBrowserViewModel.UploadSource?>(
            new("generated.bin", 2048, () => source)), cancellation.Token);
        await source.Paused.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.NotNull(simulated.LastCreated);
        Assert.Equal(1, simulated.GetChunkCount(simulated.LastCreated.FileId));

        if (interruption is "switch" or "switch-late-read")
        {
            app.ClearSession();
            app.Session.ConfigureServer("https://second.invalid");
            app.Session.SetToken("dummy-second");
            if (interruption == "switch-late-read") source.ReleaseRead.TrySetResult();
        }
        else if (interruption == "cancel") cancellation.Cancel();
        else source.ReleaseRead.TrySetResult();

        await upload.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(source.WasDisposed);
        Assert.Equal(0, simulated.FinalizedCount);
        Assert.Single(simulated.UploadEpochHeaders);
        Assert.All(traffic.Sent, req => Assert.Equal(("first.invalid", "dummy-first"), req));
        if (interruption == "provider-error")
        {
            Assert.Equal(1, simulated.DeletedCount);
            Assert.Equal(1, simulated.ReleasedCount);
        }
    }

    private sealed class Recorder(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public ConcurrentQueue<(string Host, string? Token)> Sent { get; } = new();
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Sent.Enqueue((request.RequestUri!.Host, request.Headers.Authorization?.Parameter));
            return base.SendAsync(request, cancellationToken);
        }
    }

    private sealed class InterruptedSource(bool returnLateBytes) : Stream
    {
        public TaskCompletionSource Paused { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseRead { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool WasDisposed { get; private set; }
        private bool _first = true;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_first)
            {
                _first = false;
                buffer.Span.Fill(0x6A);
                return buffer.Length;
            }
            Paused.TrySetResult();
            if (returnLateBytes)
            {
                // A provider may complete its read after the old session was cancelled.
                await ReleaseRead.Task;
                buffer.Span.Fill(0x7A);
                return buffer.Length;
            }
            await ReleaseRead.Task.WaitAsync(cancellationToken);
            throw new IOException("synthetic input unavailable");
        }
        protected override void Dispose(bool disposing) { WasDisposed = true; base.Dispose(disposing); }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
