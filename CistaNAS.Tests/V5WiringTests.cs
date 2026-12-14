using Microsoft.AspNetCore.Http;
using System.Security.Claims;
using CistaNAS.Web.Services;
using CistaNAS.Web.Volume;
using CistaNAS.Web.Api;
using CistaNAS.Web.Crypto.V5;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

public sealed class V5WiringTests
{
    [Fact]
    public async Task DeleteEndpointDistinguishesMissingStaleAndCurrentRevision()
    {
        var (provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var services = scope.ServiceProvider;
        var service = services.GetRequiredService<V5TransportService>();
        await services.GetRequiredService<GroupService>().CreateGroupAsync("http", "alice");
        await services.GetRequiredService<VolumeService>().CreateGroupE2eeAsync("http", "alice",
            new VolumeHeader.UserWrappedKey(), 4096, transportProtocol: VolumeHeader.V5GroupTransportProtocol);
        var file = await service.CreateFileAsync("http", "alice", new("name", 44, 1, StagedUpload: true));
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddSingleton(service);
        await using var app = builder.Build();
        app.MapGroup("/api").MapV5Api();
        var endpoint = ((IEndpointRouteBuilder)app).DataSources.SelectMany(d => d.Endpoints)
            .OfType<RouteEndpoint>().Single(e => e.RoutePattern.RawText == "/api/v5/groups/{groupName}/files/{fileId}"
                && e.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods.Contains("DELETE"));
        async Task<int> Delete(string query)
        {
            var ctx = new DefaultHttpContext { RequestServices = app.Services,
                User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "alice")], "test")) };
            ctx.Request.Method = "DELETE";
            ctx.Request.RouteValues["groupName"] = "http";
            ctx.Request.RouteValues["fileId"] = file.FileId;
            ctx.Request.Headers[E2eeWriteLeaseService.HeaderName] = file.WriteLeaseToken;
            ctx.Request.QueryString = new QueryString(query);
            await endpoint.RequestDelegate!(ctx);
            return ctx.Response.StatusCode;
        }
        Assert.Equal(400, await Delete(""));
        Assert.Equal(400, await Delete("?expectedRevision=-1"));
        Assert.Equal(409, await Delete("?expectedRevision=0"));
        long current = (await service.ListEntriesAsync("http", "alice")).Revision;
        Assert.Equal(204, await Delete($"?expectedRevision={current}"));
    }

    [Fact]
    public void MapV5Api_IsMountedAsAnIndependentApiVersion()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddRouting();
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter();
        builder.Services.AddSingleton<V5TransportService>();

        using var app = builder.Build();
        app.MapGroup("/api").MapV5Api();

        var actual = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(dataSource => dataSource.Endpoints)
            .OfType<RouteEndpoint>()
            .Select(endpoint =>
            {
                string methods = string.Join(',',
                    endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? []);
                return $"{methods} {endpoint.RoutePattern.RawText}";
            })
            .ToHashSet(StringComparer.Ordinal);

        Assert.Contains("GET /api/v5/groups/{groupName}/transport-key", actual);
        Assert.Contains("GET /api/v5/group-volumes", actual);
        Assert.Contains("POST /api/v5/groups/{groupName}/volume", actual);
        Assert.Contains("GET /api/v5/groups/{groupName}/volume", actual);
        Assert.Contains("DELETE /api/v5/groups/{groupName}/volume", actual);
        Assert.Contains("GET /api/v5/groups/{groupName}/e2ee-key", actual);
        Assert.Contains("GET /api/v5/groups/{groupName}/group-key-info", actual);
        Assert.Contains("POST /api/v5/groups/{groupName}/rotate-group-key", actual);
        Assert.Contains("POST /api/v5/groups/{groupName}/rewrap-file-keys", actual);
        Assert.Contains("POST /api/v5/groups/{groupName}/mount", actual);
        Assert.Contains("GET /api/v5/groups/{groupName}/entries", actual);
        Assert.Contains("POST /api/v5/groups/{groupName}/directories", actual);
        Assert.Contains("DELETE /api/v5/groups/{groupName}/directories/{directoryId}", actual);
        Assert.Contains("POST /api/v5/groups/{groupName}/move", actual);
        Assert.Contains(
            "POST /api/v5/groups/{groupName}/files/{fileId}/write-lease", actual);
        Assert.Contains(
            "PUT /api/v5/groups/{groupName}/files/{fileId}/chunks/{chunkIndex}", actual);
        Assert.Contains(
            "GET /api/v5/groups/{groupName}/files/{fileId}/chunks/{chunkIndex}", actual);
        Assert.DoesNotContain(actual,
            route => route.Contains("/api/v1/v5", StringComparison.Ordinal));
    }
}
