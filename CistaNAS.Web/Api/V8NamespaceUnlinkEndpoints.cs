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
internal static class V8NamespaceUnlinkEndpoints
{
    private const int MaxBody = 16384;
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 10, PropertyNameCaseInsensitive = false, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static void MapV8NamespaceUnlinks(this IEndpointRouteBuilder app, Guid deployment, V8SequentialWriterDrain? writerDrain = null)
    {
        if (deployment == Guid.Empty) throw new ArgumentException("V8 deployment identity required.");
        var routes = app.MapGroup("/api/v8/owner/volumes").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        V8OwnerWriteLifecycle.GuardMutations(routes, V8OwnerWriteLifecycle.Bind(app, writerDrain));
        routes.MapPost("/{volume:guid}/namespace/root-unlinks", async (Guid volume, int epoch, HttpContext ctx,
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
            V8RootFileUnlinkProof? request;
            try { request = JsonSerializer.Deserialize<V8RootFileUnlinkProof>(body.AsSpan(0, length), Wire); }
            catch (JsonException) { return Results.BadRequest(); }
            if (request is not { PreviousName.Mutation: { } source }
                || source.DeploymentId != deployment || source.VolumeId != volume || source.KeyEpoch != epoch)
                return Results.BadRequest();
            return (await new V8RootFileUnlinkStore(db).UnlinkAsync(account.Id, request, ct)) switch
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
