using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem.Fuse;

namespace CistaNAS.Fuse.Tests;

public sealed class OrdinaryFuseTests
{
    [Fact]
    public async Task OneHandleSerializesConcurrentWriteBehindInFlightFlush()
    {
        using var server = new OrdinaryServer([1, 2]) { DelayNextCommit = true };
        await using var fs = Create(server, out var http);
        using (http)
        {
            ulong fd = await fs.OpenAsync("file", write: true, create: false, truncate: false);
            await fs.WriteAsync(fd, new byte[] { 3 }, 0);
            Task first = fs.FlushAsync(fd);
            await server.CommitStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Task next = fs.WriteAsync(fd, new byte[] { 4 }, 1);
            Assert.False(next.IsCompleted);
            server.ReleaseCommit.TrySetResult();
            await first;
            await next;
            Assert.Equal(new byte[] { 3, 2 }, server.Bytes);
            await fs.FsyncAsync(fd);
            await fs.ReleaseAsync(fd);
            Assert.Equal(new byte[] { 3, 4 }, server.Bytes);
            Assert.Equal(new[] { "\"gen-0\"", "\"gen-1\"" }, server.Matches);
        }
    }

    [Fact]
    public async Task EmptyExistingFileUsesStrongVersion_AndShortenClearsTheDiscardedTail()
    {
        using var server = new OrdinaryServer([]);
        await using var fs = Create(server, out var http);
        using (http)
        {
            ulong fd = await fs.OpenAsync("file", write: true, create: false, truncate: false);
            await fs.WriteAsync(fd, new byte[] { 8, 9, 10 }, 0);
            await fs.TruncateAsync(fd, 1);
            await fs.TruncateAsync(fd, 3);
            await fs.FsyncAsync(fd);
            await fs.ReleaseAsync(fd);
            Assert.Equal(new byte[] { 8, 0, 0 }, server.Bytes);
            Assert.Equal(new[] { "\"gen-0\"" }, server.Matches);
        }
    }

    [Fact]
    public async Task NewFileUsesCreateOnlyAndNeverOverwritesConcurrentWinner()
    {
        using var server = new OrdinaryServer(null);
        await using var fs = Create(server, out var http);
        using (http)
        {
            ulong fd = await fs.OpenAsync("file", write: true, create: true, truncate: false, exclusive: true);
            await fs.WriteAsync(fd, new byte[] { 1 }, 0);
            server.ReplaceExternally([2, 3]);
            var error = await Assert.ThrowsAnyAsync<IOException>(() => fs.FlushAsync(fd));
            Assert.Contains("exists", error.Message);
            await fs.ReleaseAsync(fd);
            Assert.Equal(new byte[] { 2, 3 }, server.Bytes);
            Assert.True(server.CreateOnlySeen);
        }
    }

    [Fact]
    public async Task CapFailureCannotPublishTruncatedFile()
    {
        using var server = new OrdinaryServer([7, 8, 9]);
        await using var fs = Create(server, out var http);
        using (http)
        {
            ulong fd = await fs.OpenAsync("file", write: true, create: false, truncate: true);
            await Assert.ThrowsAnyAsync<IOException>(
                () => fs.WriteAsync(fd, new byte[] { 1 }, OrdinaryFuseAdapter.WritableBytes));
            await Assert.ThrowsAnyAsync<IOException>(() => fs.FlushAsync(fd));
            await fs.ReleaseAsync(fd);
            Assert.Equal(new byte[] { 7, 8, 9 }, server.Bytes);
            Assert.Empty(server.Matches);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NewNamesUseTheAdvertisedUtf8ByteLimit(bool emoji)
    {
        string max = emoji ? string.Concat(Enumerable.Repeat("🚀", 63)) + "xyz" : new string('a', 255);
        string tooLong = emoji ? string.Concat(Enumerable.Repeat("🚀", 64)) : max + "a";
        using var server = new OrdinaryServer(null, max);
        await using var fs = Create(server, out var http);
        using (http)
        {
            await Assert.ThrowsAsync<PathTooLongException>(
                () => fs.OpenAsync(tooLong, write: true, create: true, truncate: false, exclusive: true));
            Assert.Null(server.Bytes);
            Assert.False(server.CreateOnlySeen);

            ulong fd = await fs.OpenAsync(max, write: true, create: true, truncate: false, exclusive: true);
            await fs.WriteAsync(fd, new byte[] { 2, 3 }, 0);
            await fs.FsyncAsync(fd);
            await fs.ReleaseAsync(fd);
            Assert.Equal(new byte[] { 2, 3 }, server.Bytes);
            Assert.True(server.CreateOnlySeen);
        }
    }

    [Fact]
    public async Task ExistingLongNameCanStillBeOpenedAndSavedWithoutCreatingAnotherEntry()
    {
        string legacy = new('a', 256);
        using var server = new OrdinaryServer([1, 2], legacy);
        await using var fs = Create(server, out var http);
        using (http)
        {
            ulong fd = await fs.OpenAsync(legacy, write: true, create: true, truncate: false);
            await fs.WriteAsync(fd, new byte[] { 3 }, 0);
            await fs.FsyncAsync(fd);
            await fs.ReleaseAsync(fd);
            Assert.Equal(new byte[] { 3, 2 }, server.Bytes);
            Assert.False(server.CreateOnlySeen);
            Assert.Single(server.Matches);
        }
    }

    [Fact]
    public async Task BrowseCoalescesConcurrentRequestsAndExpiresWithoutServingOnError()
    {
        var clock = new BrowseClock();
        using var server = new OrdinaryServer([1]) { DelayFirstList = true };
        await using var fs = Create(server, out var http, clock);
        using (http)
        {
            var stat = fs.GetAttrAsync("file");
            await server.ListStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var listing = fs.ReadDirAsync("");
            server.ReleaseList.TrySetResult();
            await stat;
            Assert.Single(await listing);
            Assert.Equal(1, server.ListCalls);

            server.ReplaceExternally([1, 2, 3]);
            await fs.GetAttrAsync("file");
            Assert.Equal(1, server.ListCalls);

            clock.Now += OrdinaryFuseAdapter.BrowseLifetime.Ticks;
            server.FailNextList = true;
            await Assert.ThrowsAsync<HttpRequestException>(() => fs.ReadDirAsync(""));
            Assert.Single(await fs.ReadDirAsync(""));
            Assert.Equal(3, server.ListCalls);
        }
    }

    [Fact]
    public async Task OversizedBrowseSharesInFlightListingWithoutCachingIt()
    {
        using var server = new OrdinaryServer([1]) { DelayFirstList = true, ExtraEntries = 1024 };
        await using var fs = Create(server, out var http, new BrowseClock());
        using (http)
        {
            var first = fs.GetAttrAsync("file");
            await server.ListStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var concurrent = Enumerable.Range(0, 7).Select(_ => fs.ReadDirAsync("")).ToArray();
            server.ReleaseList.TrySetResult();
            await first;
            foreach (var listing in await Task.WhenAll(concurrent)) Assert.Equal(1025, listing.Count);
            Assert.Equal(1, server.ListCalls);
            Assert.Equal(1025, (await fs.ReadDirAsync("")).Count);
            Assert.Equal(2, server.ListCalls);
        }
    }

    [Fact]
    public async Task CancellingBrowseLeaderDoesNotCancelOtherWaiters()
    {
        using var server = new OrdinaryServer([1]) { DelayFirstList = true, ExtraEntries = 1024 };
        await using var fs = Create(server, out var http, new BrowseClock());
        using (http)
        using (var cancelled = new CancellationTokenSource())
        {
            var first = fs.GetAttrAsync("file", cancelled.Token);
            await server.ListStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var second = fs.ReadDirAsync("");
            cancelled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
            server.ReleaseList.TrySetResult();
            Assert.Equal(1025, (await second).Count);
            Assert.Equal(1, server.ListCalls);
        }
    }

    [Fact]
    public async Task OpenUsesFreshServerIdentityAndSaveInvalidatesBrowseSnapshot()
    {
        var clock = new BrowseClock();
        using var server = new OrdinaryServer([1]);
        await using var fs = Create(server, out var http, clock);
        using (http)
        {
            await fs.GetAttrAsync("file");
            server.ReplaceExternally([2, 3]);
            var handle = await fs.OpenAsync("file", write: true, create: false, truncate: false);
            Assert.Equal(2, server.ListCalls);
            await fs.WriteAsync(handle, new byte[] { 4 }, 2);
            await fs.FsyncAsync(handle);
            await fs.ReleaseAsync(handle);
            Assert.Single(await fs.ReadDirAsync(""));
            Assert.Equal(3, server.ListCalls);
            Assert.Equal(new byte[] { 2, 3, 4 }, server.Bytes);
            Assert.Equal(new[] { "\"gen-1\"" }, server.Matches);
        }
    }

    [Fact]
    public async Task BrowseResponseStartedBeforeSaveCannotRepopulateSnapshot()
    {
        using var server = new OrdinaryServer([1]);
        await using var fs = Create(server, out var http, new BrowseClock());
        using (http)
        {
            var handle = await fs.OpenAsync("file", write: true, create: false, truncate: false);
            server.DelayFirstList = true;
            var stale = fs.ReadDirAsync("");
            await server.ListStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await fs.WriteAsync(handle, new byte[] { 6 }, 1);
            await fs.FsyncAsync(handle);
            var fresh = fs.GetAttrAsync("file");
            server.ReleaseList.TrySetResult();
            Assert.Equal(1, Assert.Single(await stale).Length);
            Assert.Equal(2, (await fresh).Length);
            Assert.Equal(2, Assert.Single(await fs.ReadDirAsync("")).Length);
            Assert.Equal(3, server.ListCalls);
        }
    }

    private sealed class BrowseClock : TimeProvider
    {
        public long Now { get; set; }
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Now;
    }

    private static OrdinaryFuseAdapter Create(OrdinaryServer server, out HttpClient http, TimeProvider? clock = null)
    {
        http = new HttpClient(server, disposeHandler: false) { BaseAddress = new Uri("http://127.0.0.1/") };
        return new(new CistaNasApiClient(http), "vol", Path.GetTempPath(), clock ?? TimeProvider.System);
    }

    private sealed class OrdinaryServer(byte[]? bytes, string name = "file") : HttpMessageHandler
    {
        private readonly Guid _id = Guid.NewGuid();
        private int _generation;
        public byte[]? Bytes { get; private set; } = bytes;
        public bool DelayNextCommit { get; set; }
        public int ExtraEntries { get; init; }
        public bool DelayFirstList { get; set; }
        public bool FailNextList { get; set; }
        public int ListCalls { get; private set; }
        public TaskCompletionSource ListStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseList { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool CreateOnlySeen { get; private set; }
        public List<string> Matches { get; } = [];
        public TaskCompletionSource CommitStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseCommit { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        private EntityTagHeaderValue Etag => new($"\"gen-{_generation}\"");
        private object Metadata() => new
        {
            entryId = _id, name, length = Bytes!.Length,
            createdAt = DateTimeOffset.UnixEpoch, modifiedAt = DateTimeOffset.UnixEpoch,
        };
        public void ReplaceExternally(byte[] replacement) { Bytes = replacement; _generation++; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Get && request.RequestUri!.AbsolutePath.EndsWith('/'))
            {
                ListCalls++;
                if (FailNextList)
                {
                    FailNextList = false;
                    return new(HttpStatusCode.ServiceUnavailable);
                }
                object[] files = Bytes is null ? [] : [Metadata()];
                if (ExtraEntries > 0)
                    files = files.Concat(Enumerable.Range(0, ExtraEntries).Select(i => (object)new
                    {
                        entryId = _id, name = $"synthetic-{i}", length = 1,
                        createdAt = DateTimeOffset.UnixEpoch, modifiedAt = DateTimeOffset.UnixEpoch,
                    })).ToArray();
                if (DelayFirstList)
                {
                    DelayFirstList = false;
                    ListStarted.TrySetResult();
                    await ReleaseList.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
                }
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { files }) };
            }

            if (request.Method == HttpMethod.Get)
            {
                if (Bytes is null) return new(HttpStatusCode.NotFound);
                var found = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Bytes) };
                found.Headers.ETag = Etag;
                return found;
            }

            Assert.Equal(HttpMethod.Put, request.Method);
            var match = request.Headers.IfMatch.SingleOrDefault();
            var exclude = request.Headers.IfNoneMatch.SingleOrDefault();
            if (match is not null) Matches.Add(match.ToString());
            if (exclude is not null) CreateOnlySeen = true;
            if (exclude == EntityTagHeaderValue.Any && Bytes is not null
                || match is not null && (Bytes is null || !match.Equals(Etag)))
                return new(HttpStatusCode.PreconditionFailed);
            Assert.True(match is not null || exclude == EntityTagHeaderValue.Any);
            if (DelayNextCommit)
            {
                DelayNextCommit = false;
                CommitStarted.TrySetResult();
                await ReleaseCommit.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            }

            Bytes = await request.Content!.ReadAsByteArrayAsync(ct);
            _generation++;
            var result = new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Metadata()) };
            result.Headers.ETag = Etag;
            return result;
        }
    }
}
