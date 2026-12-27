using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;

namespace CistaNAS.Web.Api;

// Isolated fixture adapter. Deliberately unmapped by product startup.
internal static class V8NamespaceReadEndpoints
{
    internal static void MapV8NamespaceReads(this IEndpointRouteBuilder app, Guid deployment, IStorageProvider storage, bool ownerOnly = false, bool useMetadataReadRateLimit = false)
    {
        if (deployment == Guid.Empty || !storage.SupportsImmutableCreate)
            throw new ArgumentException("An isolated V8 deployment and immutable storage are required.");
        var routes = app.MapGroup("/api/v8").RequireRateLimiting("api")
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme });
        routes.MapGet("/owner/volumes/{volume:guid}/namespace", (Guid volume, int epoch, HttpContext ctx,
            UserManager<ApplicationUser> users, AppDbContext db) => Read(volume, epoch, null, ctx, users, db)).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");
        if (!ownerOnly) routes.MapGet("/receiver-slots/{slot:guid}/volumes/{volume:guid}/namespace", (Guid slot, Guid volume,
            int epoch, HttpContext ctx, UserManager<ApplicationUser> users, AppDbContext db)
            => Read(volume, epoch, slot, ctx, users, db)).RequireRateLimiting(useMetadataReadRateLimit ? "v8-metadata-read" : "api");

        async Task<IResult> Read(Guid volume, int epoch, Guid? slot, HttpContext ctx,
            UserManager<ApplicationUser> users, AppDbContext db)
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps || epoch < 1 || volume == Guid.Empty || slot == Guid.Empty)
                return Results.BadRequest();
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(users, ctx);
            if (account is null) return Results.Unauthorized();
            var snapshot = await new V8NamespaceReadService(db, storage)
                .ListAsync(deployment, volume, epoch, account.Id, slot, ctx.RequestAborted);
            return snapshot is null ? Results.NotFound() : Results.Ok(snapshot);
        }
    }
}
