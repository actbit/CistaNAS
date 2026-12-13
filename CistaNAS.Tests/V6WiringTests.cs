using CistaNAS.Web.Api;
using CistaNAS.Web.Crypto.V6;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

public sealed class V6WiringTests
{
    [Fact]
    public void MapV6ApiUsesPostKeyExchangeAndIndependentRoutes()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddRouting();
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter();
        builder.Services.AddSingleton<V6TransportService>();

        using var app = builder.Build();
        app.MapGroup("/api").MapV6Api();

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

        Assert.Contains("POST /api/v6/groups/{groupName}/transport-key", actual);
        Assert.Contains("GET /api/v6/group-volumes", actual);
        Assert.Contains("PUT /api/v6/groups/{groupName}/files/{fileId}/chunks/{chunkIndex}", actual);
        Assert.DoesNotContain(actual, route => route.Contains("/api/v1/v6", StringComparison.Ordinal));
    }

    [Fact]
    public void TransportKeyResponseDoesNotExposeRawTransportKey()
    {
        Assert.DoesNotContain(typeof(CistaNAS.Web.Models.V6TransportKeyResponse).GetProperties(),
            property => string.Equals(property.Name, "Key", StringComparison.Ordinal));
    }
}
