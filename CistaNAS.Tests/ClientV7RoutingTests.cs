using System.Net;
using System.Net.Http.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Wasm.Services;

namespace CistaNAS.Tests;

/// <summary>デスクトップ/モバイル共有クライアントとWASMのV7経路契約。</summary>
public sealed class ClientV7RoutingTests
{
    [Fact]
    public async Task CommonAndBrowserClientsUseV7ForV7GroupVolumes()
    {
        using var handler = new RecordingHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://client.test/") };
        var common = new CistaNasApiClient(http);
        var browserVolumes = new VolumeApiClient(http);
        var browserE2ee = new E2eeApiClient(http);

        _ = await common.ListVolumesAsync();
        _ = await common.ListVolumesDetailAsync();
        _ = await browserVolumes.ListAsync();

        await common.MountAsync("group__team-v7");
        await CistaNasApiClientVolumes.MountVolumeAsync(common, "group__team-v7", "ignored");
        await browserVolumes.MountAsync("group__team-v7", "alice", null);
        Assert.True(common.UsesChaCha20("group__team-v7"));
        handler.FailV7List = true;
        _ = await browserVolumes.ListAsync();
        await common.RevokeAccessAsync("group__team-v7", "bob");
        await browserVolumes.RevokeAccessAsync("group__team-v7", "bob");
        await common.ListFilesAsync("group__team-v7");
        await common.ListEntriesAsync("group__team-v7");
        await Assert.ThrowsAsync<V7ReadIntegrityChangedException>(() =>
            common.GetChunkHashAsync("group__team-v7", "file", 0, contentGeneration: 7));
        await browserE2ee.ListFilesAsync("group__team-v7");

        Assert.Equal(2, handler.Paths.Count(path => path == "POST /api/v7/groups/team-v7/revoke"));
        Assert.Contains("POST /api/v7/groups/team-v7/mount", handler.Paths);
        Assert.Contains("GET /api/v7/groups/team-v7/files", handler.Paths);
        Assert.Contains("GET /api/v7/groups/team-v7/entries", handler.Paths);
        Assert.Contains("7", handler.ContentGenerations);
        Assert.DoesNotContain(handler.Paths,
            path => path.Contains("/api/v5/groups/team-v7", StringComparison.Ordinal));
        Assert.DoesNotContain(handler.Paths,
            path => path.Contains("/api/v1/e2ee/group__team-v7", StringComparison.Ordinal));
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public bool FailV7List { get; set; }
        public List<string> Paths { get; } = [];
        public List<string> ContentGenerations { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            Paths.Add($"{request.Method.Method} {path}");
            if (request.Headers.TryGetValues(V7TransferProtocol.ContentGenerationHeader, out var generations))
                ContentGenerations.Add(generations.Single());
            if (path.EndsWith("/chunk-hash/0", StringComparison.Ordinal))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict)
                    { Content = JsonContent.Create(new { code = V7TransferProtocol.ReadIntegrityChanged }) });

            if (request.Method == HttpMethod.Get && path == "/api/v1/volumes")
                return Task.FromResult(Json(Array.Empty<object>()));
            if (request.Method == HttpMethod.Get && path == "/api/v5/group-volumes")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            if (request.Method == HttpMethod.Get && path == "/api/v7/group-volumes")
                return Task.FromResult(FailV7List
                    ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                    : Json(new[] { GroupVolume() }));
            if (request.Method == HttpMethod.Post && path.EndsWith("/mount", StringComparison.Ordinal))
                return Task.FromResult(Json(GroupVolume()));
            if (request.Method == HttpMethod.Post && path.EndsWith("/revoke", StringComparison.Ordinal))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            if (request.Method == HttpMethod.Get && path.EndsWith("/files", StringComparison.Ordinal))
                return Task.FromResult(Json(new { files = Array.Empty<object>() }));
            if (request.Method == HttpMethod.Get && path.EndsWith("/entries", StringComparison.Ordinal))
                return Task.FromResult(Json(new { files = Array.Empty<object>(), directories = Array.Empty<object>(), revision = 0L }));

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static object GroupVolume() => new
        {
            name = "group__team-v7",
            encrypted = true,
            encryptionMode = "group-e2ee",
            ownerUser = "alice",
            isMounted = true,
            requiresV7GroupTransport = true,
            usesChaCha20Chunks = true,
        };

        private static HttpResponseMessage Json(object value) =>
            new(HttpStatusCode.OK) { Content = JsonContent.Create(value) };
    }
}
