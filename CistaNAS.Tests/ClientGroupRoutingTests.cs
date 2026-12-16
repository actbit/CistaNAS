using System.Net;
using System.Net.Http.Json;
using CistaNAS.Client.Api;
using CistaNAS.Wasm.Services;

namespace CistaNAS.Tests;

/// <summary>
/// Desktop / Mobile が共有する API クライアントと、ブラウザ WASM クライアントの
/// v7 グループボリューム境界を確認する契約テスト。
/// </summary>
public sealed class ClientGroupRoutingTests
{
    [Fact]
    public async Task CommonAndBrowserClientsUseV7ForGroupVolumesAndKeepV1ForLegacyVolumes()
    {
        using var handler = new RecordingHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://client.test/") };
        var common = new CistaNasApiClient(http);
        var browserVolumes = new VolumeApiClient(http);
        var browserE2ee = new E2eeApiClient(http);

        List<VolumeListItem> commonVolumes = await common.ListVolumesAsync();
        List<VolumeDetail> commonDetails = await common.ListVolumesDetailAsync();
        IReadOnlyList<CistaNAS.Wasm.Models.VolumeInfo> browserVolumeList = await browserVolumes.ListAsync();

        Assert.Contains(commonVolumes, volume => volume.Name == "group__team"
            && volume.RequiresV7GroupTransport);
        Assert.Contains(commonDetails, volume => volume.Name == "group__team"
            && volume.RequiresV7GroupTransport
            && volume.VolumeId == Guid.Parse("567830fae9a74b1a84c62b85a09a1475"));
        Assert.Null(Assert.Single(commonDetails, volume => volume.Name == "legacy").VolumeId);
        Assert.Contains(browserVolumeList, volume => volume.Name == "group__team"
            && volume.RequiresV7GroupTransport);

        await common.MountAsync("group__team");
        await CistaNasApiClientVolumes.MountVolumeAsync(common, "group__team", "ignored");
        await browserVolumes.MountAsync("group__team", "alice", "ignored");
        await common.RevokeAccessAsync("group__team", "bob");
        await browserVolumes.RevokeAccessAsync("group__team", "bob");
        Assert.Equal(2, handler.Paths.Count(path => path == "POST /api/v7/groups/team/revoke"));
        await common.ListFilesAsync("group__team");
        await common.ListEntriesAsync("group__team");
        await browserE2ee.ListFilesAsync("group__team");

        await CistaNasApiClientFiles.ListFilesAsync(common, "legacy");
        await browserE2ee.ListFilesAsync("legacy");

        Assert.Contains("POST /api/v7/groups/team/mount", handler.Paths);
        Assert.Contains("GET /api/v7/groups/team/files", handler.Paths);
        Assert.Contains("GET /api/v7/groups/team/entries", handler.Paths);
        Assert.Contains("GET /api/v1/files/legacy/", handler.Paths);
        Assert.Contains("GET /api/v1/e2ee/legacy/files", handler.Paths);
        Assert.DoesNotContain(handler.Paths,
            path => path.Contains("/api/v1/e2ee/group__team", StringComparison.Ordinal));
        Assert.DoesNotContain(handler.Paths,
            path => path.Contains("/api/v1/files/group__team", StringComparison.Ordinal));
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<string> Paths { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            string method = request.Method.Method;
            Paths.Add($"{method} {path}");

            if (method == "GET" && path == "/api/v1/volumes")
                return Task.FromResult(Json(new[]
                {
                    new { name = "legacy", encrypted = true, encryptionMode = "e2ee",
                        ownerUser = "alice", isMounted = true },
                }));

            if (method == "GET" && path == "/api/v7/group-volumes")
                return Task.FromResult(Json(new[] { GroupVolume() }));

            if (method == "POST" && path == "/api/v7/groups/team/revoke")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));

            if (method == "POST" && path == "/api/v7/groups/team/mount")
                return Task.FromResult(Json(GroupVolume()));

            if (method == "GET" && path == "/api/v7/groups/team/files")
                return Task.FromResult(Json(new { files = Array.Empty<object>() }));

            if (method == "GET" && path == "/api/v7/groups/team/entries")
                return Task.FromResult(Json(new
                {
                    files = Array.Empty<object>(),
                    directories = Array.Empty<object>(),
                    revision = 0L,
                }));

            if (method == "GET" && path == "/api/v1/files/legacy/")
                return Task.FromResult(Json(new { files = Array.Empty<object>() }));

            if (method == "GET" && path == "/api/v1/e2ee/legacy/files")
                return Task.FromResult(Json(new { files = Array.Empty<object>() }));

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static object GroupVolume() => new
        {
            name = "group__team",
            volumeId = "567830fae9a74b1a84c62b85a09a1475",
            encrypted = true,
            encryptionMode = "group-e2ee",
            cipherAlgorithm = "aes-256-gcm",
            keySize = 256,
            ownerUser = "alice",
            isMounted = true,
            createdAt = DateTimeOffset.UtcNow,
            authorizedUsers = new[] { "alice" },
            authorizedGroups = new[] { "team" },
            requiresV7GroupTransport = true,
        };

        private static HttpResponseMessage Json(object value) =>
            new(HttpStatusCode.OK) { Content = JsonContent.Create(value) };
    }
}
