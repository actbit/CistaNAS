using CistaNAS.Web.Api;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CistaNAS.Tests;

public sealed class V8MetadataRateRoutingTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task OnlyExplicitNormalV8MetadataGetsDedicatedPolicy(bool normal, bool readOnly)
    {
        var root = Directory.CreateTempSubdirectory("v8-metadata-rate-fixture-");
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.Services.AddRouting();
            builder.Services.AddAuthorization();
            builder.Services.AddRateLimiter();
            // Only route metadata is inspected. Mark the endpoint parameters as services;
            // never resolve those services, open a database or listen on a socket.
            builder.Services.AddScoped<AppDbContext>(_ => throw new InvalidOperationException());
            builder.Services.AddScoped<UserManager<ApplicationUser>>(_ => throw new InvalidOperationException());
            await using var app = builder.Build();
            var store = new LocalStorageProvider(root.FullName, enableImmutableCreate: true);
            Guid deployment = Guid.NewGuid();
            app.MapV8NamespaceReads(deployment, store, useMetadataReadRateLimit: normal);
            app.MapV8PinnedFileReads(deployment, store, readOnly: readOnly, useFileReadRateLimit: normal,
                useMetadataReadRateLimit: normal);
            var routes = ((IEndpointRouteBuilder)app).DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToArray();
            string policy = normal ? "v8-metadata-read" : "api";
            string descriptor = "/api/v8/owner/volumes/{volumeId:guid}/files/{fileId:guid}";
            string receiver = "/api/v8/receiver-slots/{slotId:guid}/volumes/{volumeId:guid}/files/{fileId:guid}";
            void AssertPolicy(string path, string method, string expected)
            {
                var endpoint = Assert.Single(routes.Where(e => e.RoutePattern.RawText == path
                    && e.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods.Contains(method) == true));
                Assert.Equal(expected, endpoint.Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName);
                Assert.NotNull(endpoint.Metadata.GetMetadata<IAuthorizeData>());
            }
            AssertPolicy(descriptor, "GET", policy);
            AssertPolicy(receiver, "GET", policy);
            AssertPolicy("/api/v8/owner/volumes/{volume:guid}/namespace", "GET", policy);
            AssertPolicy("/api/v8/receiver-slots/{slot:guid}/volumes/{volume:guid}/namespace", "GET", policy);
            AssertPolicy(descriptor + "/chunks/{ordinal:int}", "GET", normal ? "file-read" : "api");
            AssertPolicy(receiver + "/chunks/{ordinal:int}", "GET", normal ? "file-read" : "api");
            AssertPolicy("/api/v8/receiver-slots/{slotId:guid}/volumes/{volumeId:guid}/files", "GET", "api");
            if (!readOnly) AssertPolicy(descriptor + "/owner-proof", "PUT", "api");
            Assert.Equal(normal ? 4 : 0, routes.Count(e => e.Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName == "v8-metadata-read"));
        }
        finally { root.Delete(recursive: true); }
    }
}
