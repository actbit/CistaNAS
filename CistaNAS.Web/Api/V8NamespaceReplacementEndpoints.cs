using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;

namespace CistaNAS.Web.Api;

// Explicit private fixture capability. Never register from ordinary Program.
internal static class V8NamespaceReplacementEndpoints
{
    private const int MaxBody = 32768;
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 12, PropertyNameCaseInsensitive = false, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static void MapV8NamespaceFileReplacements(this IEndpointRouteBuilder app, Guid deployment,
        V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false)
    {
        if (deployment == Guid.Empty) throw new ArgumentException("V8 deployment identity required.");
        var routes = app.MapGroup("/api/v8/owner/volumes").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        var drain = V8OwnerWriteLifecycle.Bind(app, writerDrain);
        V8OwnerWriteLifecycle.GuardMutations(routes, drain);
        routes.MapMethods("/file-replace-capability", [HttpMethods.Head], (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest();
            if (!drain.IsAccepting) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            ctx.Response.Headers["X-CistaNAS-V8-Replace-Capability"] = "owner-file-replace-v1";
            return Results.NoContent();
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        routes.MapPost("/{volume:guid}/namespace/file-replacements", async (Guid volume, int epoch,
            HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps || volume == Guid.Empty || epoch < 1) return Results.BadRequest();
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            if (!ctx.Request.HasJsonContentType() || ctx.Request.ContentLength is > MaxBody) return Results.BadRequest();
            var body = new byte[MaxBody + 1];
            var ct = ctx.RequestAborted;
            int length = await ctx.Request.Body.ReadAtLeastAsync(body, body.Length, false, ct);
            if (length is < 1 or > MaxBody) return Results.BadRequest();
            V8FileReplaceProof? request;
            try { request = JsonSerializer.Deserialize<V8FileReplaceProof>(body.AsSpan(0, length), Wire); }
            catch (JsonException) { return Results.BadRequest(); }
            bool InScope(V8AuthenticatedNamespaceRecord record) => record.Mutation is { } m
                && m.DeploymentId == deployment && m.VolumeId == volume && m.KeyEpoch == epoch
                && record.OwnerId == account.Id;
            if (request is not { Source: { } source, Proposed: { } proposed, Destination.PreviousName: { } target }
                || !InScope(source) || !InScope(proposed) || !InScope(target)) return Results.BadRequest();
            return (await new V8AtomicFileReplaceStore(db).ReplaceAsync(account.Id, request, ct)) switch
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
