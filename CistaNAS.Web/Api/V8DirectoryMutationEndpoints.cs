using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;

namespace CistaNAS.Web.Api;

// Explicit isolated owner capability. No implicit Program activation.
internal static class V8DirectoryMutationEndpoints
{
    private const int MaxBody = 16384;
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 10, PropertyNameCaseInsensitive = false, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };
    private sealed record MoveRequest(V8AuthenticatedNamespaceRecord Previous, V8AuthenticatedNamespaceRecord Proposed);

    internal static void MapV8DirectoryMutations(this IEndpointRouteBuilder app, Guid deployment, V8SequentialWriterDrain? writerDrain = null, bool useMetadataReadRateLimit = false)
    {
        if (deployment == Guid.Empty) throw new ArgumentException("V8 deployment identity required.");
        var routes = app.MapGroup("/api/v8/owner/volumes").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        var drain = V8OwnerWriteLifecycle.Bind(app, writerDrain);
        V8OwnerWriteLifecycle.GuardMutations(routes, drain);
        routes.MapMethods("/directory-mutation-capability", [HttpMethods.Head], (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest();
            if (!drain.IsAccepting) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            ctx.Response.Headers["X-CistaNAS-V8-Directory-Mutation-Capability"] = "owner-directory-mutation-v1";
            return Results.NoContent();
        }).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        routes.MapPost("/{volume:guid}/namespace/directory-moves", async (Guid volume, int epoch, HttpContext ctx,
            UserManager<ApplicationUser> users, AppDbContext db) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ValidScope(volume, epoch, ctx)) return Results.BadRequest();
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            var body = await ReadAsync<MoveRequest>(ctx);
            if (body is not { Previous.Mutation: { } before, Proposed.Mutation: { } after }
                || !Matches(before, volume, epoch) || !Matches(after, volume, epoch)) return Results.BadRequest();
            return Result(await new V8DirectoryMutationStore(db).MoveAsync(account.Id, body.Previous, body.Proposed, ctx.RequestAborted));
        });
        routes.MapPost("/{volume:guid}/namespace/directory-unlinks", async (Guid volume, int epoch, HttpContext ctx,
            UserManager<ApplicationUser> users, AppDbContext db) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ValidScope(volume, epoch, ctx)) return Results.BadRequest();
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            var body = await ReadAsync<V8DirectoryUnlinkProof>(ctx);
            if (body?.PreviousName?.Mutation is not { } before || !Matches(before, volume, epoch)) return Results.BadRequest();
            return Result(await new V8DirectoryMutationStore(db).RemoveAsync(account.Id, body, ctx.RequestAborted));
        });
        bool Matches(V8NamespaceMutation m, Guid volume, int epoch)
            => m.DeploymentId == deployment && m.VolumeId == volume && m.KeyEpoch == epoch && m.FileId is null;
    }

    private static bool ValidScope(Guid volume, int epoch, HttpContext ctx)
        => ctx.Request.IsHttps && volume != Guid.Empty && epoch >= 1;

    private static async Task<T?> ReadAsync<T>(HttpContext ctx) where T : class
    {
        if (!ctx.Request.HasJsonContentType() || ctx.Request.ContentLength is > MaxBody) return null;
        byte[] body = new byte[MaxBody + 1];
        int length = await ctx.Request.Body.ReadAtLeastAsync(body, body.Length, false, ctx.RequestAborted);
        if (length is < 1 or > MaxBody) return null;
        try { return JsonSerializer.Deserialize<T>(body.AsSpan(0, length), Wire); }
        catch (JsonException) { return null; }
    }

    private static IResult Result(V8DescriptorWriteResult result) => result switch
    {
        V8DescriptorWriteResult.Written => Results.StatusCode(StatusCodes.Status201Created),
        V8DescriptorWriteResult.AlreadyWritten => Results.NoContent(),
        V8DescriptorWriteResult.Conflict => Results.Conflict(),
        V8DescriptorWriteResult.Denied => Results.NotFound(),
        _ => Results.BadRequest()
    };
}
