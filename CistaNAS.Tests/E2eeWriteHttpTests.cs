using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Client.Api;

namespace CistaNAS.Tests;

public class E2eeWriteHttpTests
{
    [Fact]
    public async Task OnlyEncryptedPayloadAndFinalizeUseWriteTransport()
    {
        using var baseHandler = new Capture();
        using var writeHandler = new Capture();
        using var normal = new HttpClient(baseHandler) { BaseAddress = Address };
        using var writes = new HttpClient(writeHandler) { BaseAddress = Address };
        var api = new CistaNasApiClient(normal, writes);
        api.SetToken("fixture-token");
        const string id = "73d7105bd83d45ef888f870c3dfaf397";
        await api.ListEntriesAsync("fixture");
        await api.UploadChunkAsync("fixture", id, 0, [1, 2, 3], "lease");
        await api.FinalizeFileAsync("fixture", id, 3, "lease");
        Assert.Equal("/api/v1/e2ee/fixture/entries", Assert.Single(baseHandler.Calls).Path);
        Assert.Equal(2, writeHandler.Calls.Count);
        Assert.All(writeHandler.Calls, req =>
        {
            Assert.Equal("fixture-token", req.Token);
            Assert.Equal("lease", req.Lease);
        });
        Assert.Contains("/upload-chunk/", writeHandler.Calls[0].Path);
        Assert.Contains("/finalize-file/", writeHandler.Calls[1].Path);
        api.ClearToken();
        Assert.Null(normal.DefaultRequestHeaders.Authorization);
        Assert.Null(writes.DefaultRequestHeaders.Authorization);
    }

    [Fact]
    public async Task V7PayloadRemainsEncryptedAndUsesWriteTransport()
    {
        using var baseHandler = new Capture();
        using var writeHandler = new Capture();
        using var normal = new HttpClient(baseHandler) { BaseAddress = Address };
        using var writes = new HttpClient(writeHandler) { BaseAddress = Address };
        var api = new CistaNasApiClient(normal, writes);
        api.SetToken("fixture-token");
        const string group = "qa-v7-group";
        using var key = new V7ClientGroupTransportKey(group, 1, RandomNumberGenerator.GetBytes(32));
        byte[] payload = [0x19, 0x2A, 0x3B];
        await api.UploadV7ChunkAsync(key, group, "a5903fdeff9545ada414c79662eb0047",
            "11428046790f44c5abe53f1a9e3520de", 0, 0, 0, payload, "lease");
        Assert.Empty(baseHandler.Calls);
        var actual = Assert.Single(writeHandler.Calls);
        Assert.Equal(HttpMethod.Put, actual.Method);
        Assert.Contains("/api/v7/groups/qa-v7-group/files/", actual.Path);
        Assert.Equal("lease", actual.Lease);
        Assert.Equal("fixture-token", actual.Token);
        Assert.True(actual.Body.Length > payload.Length);
        Assert.False(actual.Body.SequenceEqual(payload));
    }

    [Fact]
    public void RejectsDifferentWriteOrigins()
    {
        using var normal = new HttpClient { BaseAddress = Address };
        using var external = new HttpClient { BaseAddress = new Uri("https://other.invalid/") };
        Assert.Throws<ArgumentException>(() => new CistaNasApiClient(normal, external));
    }

    private static readonly Uri Address = new("https://cista.invalid/");
    private sealed record Call(HttpMethod Method, string Path, string? Token, string? Lease, byte[] Body);
    private sealed class Capture : HttpMessageHandler
    {
        public List<Call> Calls { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            Calls.Add(new(request.Method, path, request.Headers.Authorization?.Parameter,
                request.Headers.TryGetValues("X-CistaNAS-Write-Lease", out var l) ? l.First() : null,
                request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(ct)));
            if (path.EndsWith("/entries", StringComparison.Ordinal))
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new E2eeListEntriesResponse()) };
            return new(HttpStatusCode.NoContent);
        }
    }
}
