using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using CistaNAS.Client.Api;

namespace CistaNAS.Tests;

public sealed class FileRangeVersionTests
{
    [Theory]
    [InlineData("\"second\"", HttpStatusCode.PartialContent)]
    [InlineData(null, HttpStatusCode.PartialContent)]
    [InlineData(null, HttpStatusCode.PreconditionFailed)]
    public async Task RejectsUnvalidatedOrChangedContentAfterInitialRange(string? secondTag, HttpStatusCode status)
    {
        using var handler = new RangeFixture(secondTag, status);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://unit.test") };
        var api = new CistaNasApiClient(http);
        var file = new FileRangeVersion();

        Assert.Equal(new byte[] { 1, 2 }, await api.DownloadFileRangeAsync("v", "p", 0, 2, version: file));
        await Assert.ThrowsAsync<IOException>(() => api.DownloadFileRangeAsync("v", "p", 2, 2, version: file));
        Assert.Equal("\"first\"", handler.LastIfMatch);
    }

    [Fact]
    public async Task FirstRangeRequestsAndValidatesTheVersionCapturedAtOpen()
    {
        using var handler = new RangeFixture(null, HttpStatusCode.PreconditionFailed);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://unit.test") };
        var api = new CistaNasApiClient(http);
        await Assert.ThrowsAsync<IOException>(() =>
            api.DownloadFileRangeAsync("v", "p", 0, 2, version: new FileRangeVersion("\"previous\"")));
        Assert.Equal("\"previous\"", handler.LastIfMatch);
    }

    [Fact]
    public async Task LegacyMetadataProducesTheExistingServerTag()
    {
        var date = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        string source = FormattableString.Invariant($"{date.UtcTicks}:{date.UtcTicks}:32:9:legacy-object");
        string expected = "\"legacy-" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(source))) + "\"";
        using var http = new HttpClient(new LegacyListing(date)) { BaseAddress = new Uri("https://unit.test") };
        var metadata = Assert.Single(await CistaNasApiClientFiles.ListFilesAsync(new CistaNasApiClient(http), "v"));
        Assert.Equal(expected, metadata.ReadEntityTag);
    }

    private sealed class LegacyListing(DateTimeOffset date) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new { files = new[]
                {
                    new { name = "a.bin", offset = 32L, length = 9L, createdAt = date, modifiedAt = date,
                        chunkObjectId = "legacy-object" }
                } })
            });
    }

    private sealed class RangeFixture(string? secondTag, HttpStatusCode secondStatus) : HttpMessageHandler
    {
        private int _requests;
        public string? LastIfMatch { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            LastIfMatch = request.Headers.IfMatch.SingleOrDefault()?.ToString();
            bool first = ++_requests == 1;
            if (!first && secondStatus == HttpStatusCode.PreconditionFailed)
                return Task.FromResult(new HttpResponseMessage(secondStatus));
            var reply = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(first ? [1, 2] : [3, 4]) };
            reply.Content.Headers.ContentRange = first ? new(0, 1, 4) : new(2, 3, 4);
            var tag = first ? "\"first\"" : secondTag;
            if (tag is not null) reply.Headers.ETag = EntityTagHeaderValue.Parse(tag);
            return Task.FromResult(reply);
        }
    }
}

[Collection("Aspire")]
public sealed class FileRangeVersionApiTests(AspireFixture fixture)
{
    [Fact]
    public async Task RejectsLaterRangesFromAReplacementOfTheSameLength()
    {
        string volume = $"range-{Guid.NewGuid():N}";
        using var create = await fixture.Http.PostAsJsonAsync("/api/v1/volumes/",
            new { name = volume, password = "", encrypted = false });
        create.EnsureSuccessStatusCode();
        string path = $"/api/v1/files/{volume}/sample.bin";
        try
        {
            using (var initial = await fixture.Http.PostAsync(path, new ByteArrayContent([1, 2, 3, 4])))
                initial.EnsureSuccessStatusCode();

            var current = new FileRangeVersion();
            Assert.Equal(new byte[] { 1, 2 }, await fixture.Api.DownloadFileRangeAsync(volume, "sample.bin", 0, 2, version: current));

            using var issue = await fixture.Http.PostAsJsonAsync("/api/v1/stream/token",
                new { volumeName = volume, fileName = "sample.bin" });
            issue.EnsureSuccessStatusCode();
            string token = (await issue.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("token").GetString()!;
            string media = $"/api/v1/stream/{volume}/sample.bin?token={Uri.EscapeDataString(token)}";
            using var first = await ReadRange(media, 0, 1);
            Assert.Equal(HttpStatusCode.PartialContent, first.StatusCode);

            using (var changed = await fixture.Http.PostAsync(path, new ByteArrayContent([5, 6, 7, 8])))
                changed.EnsureSuccessStatusCode();

            await Assert.ThrowsAsync<IOException>(() => fixture.Api.DownloadFileRangeAsync(volume, "sample.bin", 2, 2, version: current));
            using var rejected = await ReadRange(media, 2, 3);
            Assert.Equal(HttpStatusCode.PreconditionFailed, rejected.StatusCode);
            Assert.Equal(new byte[] { 7, 8 },
                await fixture.Api.DownloadFileRangeAsync(volume, "sample.bin", 2, 2, version: new FileRangeVersion()));
        }
        finally
        {
            using var _ = await fixture.Http.DeleteAsync($"/api/v1/volumes/{volume}");
        }
    }

    [Fact]
    public async Task ListingVersionMatchesActualRangeAndRejectsFirstReadAfterRenameOver()
    {
        string volume = $"range-{Guid.NewGuid():N}";
        using var create = await fixture.Http.PostAsJsonAsync("/api/v1/volumes/",
            new { name = volume, password = "", encrypted = false });
        create.EnsureSuccessStatusCode();
        try
        {
            await fixture.Api.UploadFileAsync(volume, "original.bin", new byte[] { 1, 2 });
            await fixture.Api.UploadFileAsync(volume, "staged.tmp", new byte[] { 3, 4 });
            var entries = (await CistaNasApiClientFiles.ListFilesAsync(fixture.Api, volume)).ToDictionary(entry => entry.Name);
            var pinned = new FileRangeVersion(entries["original.bin"].ReadEntityTag!);
            using (var original = await ReadRange($"/api/v1/files/{volume}/original.bin", 0, 1))
                Assert.Equal(entries["original.bin"].ReadEntityTag, original.Headers.ETag?.ToString());

            await fixture.Api.MoveOrdinaryFileAsync(volume, "staged.tmp", "original.bin", true,
                entries["staged.tmp"].EntryId!.Value, entries["original.bin"].EntryId!.Value);
            await Assert.ThrowsAsync<IOException>(() =>
                fixture.Api.DownloadFileRangeAsync(volume, "original.bin", 0, 2, version: pinned));
            Assert.Equal(new byte[] { 3, 4 }, await fixture.Api.DownloadFileRangeAsync(volume,
                "original.bin", 0, 2, version: new FileRangeVersion(entries["staged.tmp"].ReadEntityTag!)));
        }
        finally
        {
            using var _ = await fixture.Http.DeleteAsync($"/api/v1/volumes/{volume}");
        }
    }

    private async Task<HttpResponseMessage> ReadRange(string uri, long from, long to)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Range = new RangeHeaderValue(from, to);
        return await fixture.Http.SendAsync(req);
    }
}
