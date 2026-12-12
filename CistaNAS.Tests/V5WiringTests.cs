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
