using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;

namespace CistaNAS.Web.Api;

// Fixture opt-in. Do not map from application startup.
internal static class V8NamespaceDirectoryEndpoints
{
    private const int MaxBody = 8192;
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 10, PropertyNameCaseInsensitive = false, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static void MapV8NamespaceDirectories(this IEndpointRouteBuilder app, Guid deployment,
        V8SequentialWriterDrain? writerDrain = null)
        => MapDirectories(app, deployment, parentMode: 0, writerDrain: writerDrain);

    internal static void MapV8NamespaceChildDirectories(this IEndpointRouteBuilder app, Guid deployment,
        V8SequentialWriterDrain? writerDrain = null)
        => MapDirectories(app, deployment, parentMode: 1, writerDrain: writerDrain);

    internal static void MapV8NamespaceNestedDirectories(this IEndpointRouteBuilder app, Guid deployment,
        V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false)
        => MapDirectories(app, deployment, parentMode: 2, writerDrain: writerDrain, useMetadataReadRateLimit: useMetadataReadRateLimit);

    private static void MapDirectories(IEndpointRouteBuilder app, Guid deployment, int parentMode, V8SequentialWriterDrain? writerDrain, bool useMetadataReadRateLimit = false)
    {
        if (deployment == Guid.Empty) throw new ArgumentException("V8 deployment identity required.");
        var routes = app.MapGroup("/api/v8/owner/volumes").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        var drain = V8OwnerWriteLifecycle.Bind(app, writerDrain);
        V8OwnerWriteLifecycle.GuardMutations(routes, drain);
        if (parentMode == 2)
            routes.MapMethods("/nested-directory-capability", [HttpMethods.Head], (HttpContext ctx) =>
            {
                ctx.Response.Headers.CacheControl = "no-store";
                if (!ctx.Request.IsHttps) return Results.BadRequest();
                if (!drain.IsAccepting) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                ctx.Response.Headers["X-CistaNAS-V8-Directory-Capability"] = "owner-directory-v2-nested";
                return Results.NoContent();
            }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        routes.MapPost("/{volume:guid}/namespace/" + (parentMode == 2 ? "nested-directories" : parentMode == 1 ? "root-child-directories" : "root-directories"), async (Guid volume, int epoch, HttpContext ctx,
            UserManager<ApplicationUser> users, AppDbContext db) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps || volume == Guid.Empty || epoch < 1)
                return Results.BadRequest();
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            if (!ctx.Request.HasJsonContentType() || ctx.Request.ContentLength is > MaxBody) return Results.BadRequest();
            var body = new byte[MaxBody + 1];
            var ct = ctx.RequestAborted;
            int length = await ctx.Request.Body.ReadAtLeastAsync(body, body.Length, false, ct);
            if (length is < 1 or > MaxBody) return Results.BadRequest();
            V8AuthenticatedNamespaceRecord? request;
            try { request = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(body.AsSpan(0, length), Wire); }
            catch (JsonException) { return Results.BadRequest(); }

            var store = new V8NamespaceDirectoryStore(db);
            return (parentMode == 2
                ? await store.CreateNestedAsync(deployment, volume, epoch, account.Id, request, ct)
                : parentMode == 1 ? await store.CreateRootChildAsync(deployment, volume, epoch, account.Id, request, ct)
                : await store.CreateRootAsync(deployment, volume, epoch, account.Id, request, ct)) switch
            {
                V8DescriptorWriteResult.Written => Results.StatusCode(StatusCodes.Status201Created),
                V8DescriptorWriteResult.AlreadyWritten => Results.NoContent(),
                V8DescriptorWriteResult.Conflict => Results.Conflict(),
                V8DescriptorWriteResult.Denied => Results.NotFound(),
                _ => Results.BadRequest(),
            };
        });
    }
}
