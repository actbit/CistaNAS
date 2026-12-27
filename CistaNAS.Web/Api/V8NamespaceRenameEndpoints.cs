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
internal static class V8NamespaceRenameEndpoints
{
    private const int MaxBody = 16384;
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 10, PropertyNameCaseInsensitive = false, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private sealed record RenameRequest(V8AuthenticatedNamespaceRecord Previous, V8AuthenticatedNamespaceRecord Proposed);

    internal static void MapV8NamespaceRenames(this IEndpointRouteBuilder app, Guid deployment, V8SequentialWriterDrain? writerDrain = null)
        => MapRenames(app, deployment, general: false, writerDrain);

    internal static void MapV8NamespaceFileMoves(this IEndpointRouteBuilder app, Guid deployment, V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false)
        => MapRenames(app, deployment, general: true, writerDrain, useMetadataReadRateLimit);

    private static void MapRenames(IEndpointRouteBuilder app, Guid deployment, bool general, V8SequentialWriterDrain? writerDrain, bool useMetadataReadRateLimit = false)
    {
        if (deployment == Guid.Empty) throw new ArgumentException("V8 deployment identity required.");
        var routes = app.MapGroup("/api/v8/owner/volumes").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        var drain = V8OwnerWriteLifecycle.Bind(app, writerDrain);
        V8OwnerWriteLifecycle.GuardMutations(routes, drain);
        if (general)
            routes.MapMethods("/file-move-capability", [HttpMethods.Head], (HttpContext ctx) =>
            {
                ctx.Response.Headers.CacheControl = "no-store";
                if (!ctx.Request.IsHttps) return Results.BadRequest();
                if (!drain.IsAccepting) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                ctx.Response.Headers["X-CistaNAS-V8-Move-Capability"] = "owner-file-move-v1";
                return Results.NoContent();
            }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        routes.MapPost("/{volume:guid}/namespace/" + (general ? "file-moves" : "root-renames"), async (Guid volume, int epoch, HttpContext ctx,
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
            RenameRequest? request;
            try { request = JsonSerializer.Deserialize<RenameRequest>(body.AsSpan(0, length), Wire); }
            catch (JsonException) { return Results.BadRequest(); }
            if (request is not { Previous.Mutation: { } before, Proposed.Mutation: { } after }
                || before.DeploymentId != deployment || before.VolumeId != volume || before.KeyEpoch != epoch
                || after.DeploymentId != deployment || after.VolumeId != volume || after.KeyEpoch != epoch)
                return Results.BadRequest();
            var store = new V8RootNoReplaceRenameStore(db);
            return (general
                ? await store.MoveFileAsync(account.Id, request.Previous, request.Proposed, ct)
                : await store.RenameFirstRootFileAsync(account.Id, request.Previous, request.Proposed, ct)) switch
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
